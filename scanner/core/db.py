"""Database system — SQLAlchemy 2.0 ORM (production-grade persistence).

Backs the platform entities: domains, subdomains, scans, findings, fingerprints,
users, reports, notifications, orgs/teams/projects/memberships, and the
distributed job queue. Exposes a stable Database facade used across the app.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
import socket
import uuid
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    delete,
    func,
    or_,
    select,
    text,
    update,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    relationship,
    sessionmaker,
)

from .hostname import is_wildcard_hostname, normalize_hostname, valid_hostname


class Base(DeclarativeBase):
    pass


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ProgramStatusError(ValueError):
    """Raised when a program status forbids a new scan."""


class ProgramAccessError(PermissionError):
    """Raised when a user is not assigned to a program."""


class Domain(Base):
    __tablename__ = "domains"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    root: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    owner: Mapped[str | None] = mapped_column(String, nullable=True)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)

    subdomains: Mapped[list[Subdomain]] = relationship(back_populates="domain")
    scans: Mapped[list[Scan]] = relationship(back_populates="domain")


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

    domain: Mapped[Domain] = relationship(back_populates="subdomains")


class Scan(Base):
    __tablename__ = "scans"
    __table_args__ = (Index("ix_scan_domain", "domain_id"),
                      Index("ix_scan_program", "program_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    domain_id: Mapped[int] = mapped_column(ForeignKey("domains.id"))
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_at: Mapped[str] = mapped_column(String)
    finished_at: Mapped[str] = mapped_column(String)
    total: Mapped[int] = mapped_column(Integer, default=0)
    confirmed: Mapped[int] = mapped_column(Integer, default=0)
    manual: Mapped[int] = mapped_column(Integer, default=0)
    elapsed: Mapped[float] = mapped_column(Float, default=0.0)

    domain: Mapped[Domain] = relationship(back_populates="scans")
    findings: Mapped[list[Finding]] = relationship(back_populates="scan")


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_finding_scan", "scan_id"),
        Index("ix_finding_status", "status"),
        Index("ix_finding_severity", "severity"),
        Index("ix_finding_service", "service"),
        Index("ix_finding_program_severity", "program_id", "severity"),
        Index("ix_finding_program_status", "program_id", "status"),
        Index("ix_finding_program_class", "program_id", "class"),
        Index("ix_finding_program_created", "program_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"))
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String, default="")
    vuln_class: Mapped[str] = mapped_column("class", String, default="")
    cvss: Mapped[str] = mapped_column(Text, default="{}")
    cwe: Mapped[str] = mapped_column(String, default="")
    duplicate_of: Mapped[int | None] = mapped_column(Integer, nullable=True)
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
    team: Mapped[str | None] = mapped_column(String, nullable=True)
    remediation: Mapped[str | None] = mapped_column(Text, nullable=True)
    due_at: Mapped[str | None] = mapped_column(String, nullable=True)
    sla_state: Mapped[str] = mapped_column(String, default="ok")
    escalated: Mapped[bool] = mapped_column(Boolean, default=False)
    risk_accepted: Mapped[bool] = mapped_column(Boolean, default=False)
    approved_by: Mapped[str | None] = mapped_column(String, nullable=True)
    fp_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)

    scan: Mapped[Scan] = relationship(back_populates="findings")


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


class FindingEvidence(Base):
    __tablename__ = "finding_evidence"
    __table_args__ = (Index("ix_findingevidence_finding", "finding_id"),
                      Index("ix_findingevidence_hash", "evidence_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"),
                                            nullable=False)
    evidence_id: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Evidence(Base):
    __tablename__ = "evidence"
    __table_args__ = (Index("ix_evidence_program_kind", "program_id", "kind"),
                      Index("ix_evidence_sha", "sha256"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String, default="file")
    path: Mapped[str] = mapped_column(String, default="")
    sha256: Mapped[str] = mapped_column(String, default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    mime: Mapped[str] = mapped_column(String, default="application/octet-stream")
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    meta: Mapped[str] = mapped_column("metadata", Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class EvidenceLink(Base):
    __tablename__ = "evidence_links"
    __table_args__ = (Index("ix_evidencelink_finding", "finding_id"),
                      Index("ix_evidencelink_evidence", "evidence_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"),
                                            nullable=False)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"),
                                             nullable=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class EvidenceChain(Base):
    __tablename__ = "evidence_chain"
    __table_args__ = (Index("ix_evidencechain_evidence", "evidence_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[int] = mapped_column(ForeignKey("evidence.id"),
                                             nullable=False)
    prev_hash: Mapped[str] = mapped_column(String, default="")
    hash: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ReportTemplate(Base):
    __tablename__ = "report_templates"
    __table_args__ = (Index("ix_reporttemplate_name", "name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    version: Mapped[str] = mapped_column(String, default="1")
    format: Mapped[str] = mapped_column(String, default="md")
    body: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class FindingReport(Base):
    __tablename__ = "finding_reports"
    __table_args__ = (Index("ix_findingreport_finding", "finding_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(Integer, nullable=False)
    format: Mapped[str] = mapped_column(String, default="md")
    template: Mapped[str] = mapped_column(String, default="bugcrowd")
    path: Mapped[str] = mapped_column(String, default="")
    sha256: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Technology(Base):
    __tablename__ = "technologies"
    __table_args__ = (Index("ix_technology_name", "name"),
                      Index("ix_technology_category", "category"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    category: Mapped[str] = mapped_column(String, default="")
    version: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    risk: Mapped[str] = mapped_column(String, default="informational")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class TechAsset(Base):
    __tablename__ = "tech_assets"
    __table_args__ = (Index("ix_techasset_asset", "asset_id"),
                      Index("ix_techasset_tech", "technology_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int] = mapped_column(Integer, nullable=False)
    technology_id: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class TechRule(Base):
    __tablename__ = "tech_rules"
    __table_args__ = (Index("ix_techrule_name", "name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    category: Mapped[str] = mapped_column(String, default="")
    signature: Mapped[str] = mapped_column(Text, default="{}")
    risk: Mapped[str] = mapped_column(String, default="informational")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class KBEntry(Base):
    __tablename__ = "kb_entries"
    __table_args__ = (Index("ix_kbentry_kind", "kind"),
                      Index("ix_kbentry_program", "program_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    kind: Mapped[str] = mapped_column(String, default="note")
    title: Mapped[str] = mapped_column(String, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    encrypted: Mapped[bool] = mapped_column(Boolean, default=False)
    tags: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class KBLink(Base):
    __tablename__ = "kb_links"
    __table_args__ = (Index("ix_kblink_entry", "entry_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    entry_id: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class KBAttachment(Base):
    __tablename__ = "kb_attachments"
    __table_args__ = (Index("ix_kbattach_entry", "entry_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    entry_id: Mapped[int] = mapped_column(Integer, nullable=False)
    evidence_id: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AutoWorkflow(Base):
    __tablename__ = "auto_workflows"
    __table_args__ = (Index("ix_autowf_program", "program_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    definition: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String, default="active")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AutoWorkflowRun(Base):
    __tablename__ = "auto_workflow_runs"
    __table_args__ = (Index("ix_autowfrun_workflow", "workflow_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow_id: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending")
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    stats: Mapped[str] = mapped_column(Text, default="{}")


class AutoWorkflowStep(Base):
    __tablename__ = "auto_workflow_steps"
    __table_args__ = (Index("ix_autowfstep_run", "run_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(Integer, nullable=False)
    step: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    output: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AutoSchedule(Base):
    __tablename__ = "auto_schedules"
    __table_args__ = (Index("ix_autosched_workflow", "workflow_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow_id: Mapped[int] = mapped_column(Integer, nullable=False)
    cron: Mapped[str] = mapped_column(String, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AnalyticsDaily(Base):
    __tablename__ = "analytics_daily"
    __table_args__ = (Index("ix_analytics_daily_prog_date",
                            "program_id", "date"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    date: Mapped[str] = mapped_column(String, nullable=False)
    assets: Mapped[int] = mapped_column(Integer, default=0)
    findings: Mapped[int] = mapped_column(Integer, default=0)
    confirmed: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AnalyticsTech(Base):
    __tablename__ = "analytics_tech"
    __table_args__ = (Index("ix_analytics_tech_prog_date",
                            "program_id", "date"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    date: Mapped[str] = mapped_column(String, nullable=False)
    technology: Mapped[str] = mapped_column(String, nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AnalyticsSeverity(Base):
    __tablename__ = "analytics_severity"
    __table_args__ = (Index("ix_analytics_sev_prog_date",
                            "program_id", "date"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    date: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)
    count: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class LegalHold(Base):
    __tablename__ = "legal_holds"
    __table_args__ = (Index("ix_legalhold_program", "program_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str | None] = mapped_column(String, nullable=True)
    reason: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    # Audit trail for release: NULL while the hold is active. Releases are
    # soft (stamp, never delete) so who/when released stays queryable.
    released_at: Mapped[str | None] = mapped_column(String, nullable=True)
    released_by: Mapped[str | None] = mapped_column(String, nullable=True)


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
    password_changed_at: Mapped[str] = mapped_column(String, default=_now)
    tenant_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True)
    permissions: Mapped[str] = mapped_column(Text, default="[]")  # JSON list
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


class Team(Base):
    __tablename__ = "teams"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"))
    name: Mapped[str] = mapped_column(String)


class Project(Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    org_id: Mapped[int] = mapped_column(ForeignKey("organizations.id"))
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


class SecurityCheck(Base):
    __tablename__ = "security_checks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[str] = mapped_column(String, default="1.0")
    dependencies: Mapped[str] = mapped_column(Text, default="[]")
    required_input: Mapped[str] = mapped_column(Text, default="[]")
    risk_category: Mapped[str] = mapped_column(String, default="")
    asset_types: Mapped[str] = mapped_column(Text, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class SecurityCheckRun(Base):
    __tablename__ = "security_check_runs"
    __table_args__ = (Index("ix_security_run_program", "program_id"),
                      Index("ix_security_run_check", "check_name"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_name: Mapped[str] = mapped_column(String, nullable=False)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    root: Mapped[str] = mapped_column(String, default="")
    asset: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="running")
    progress: Mapped[int] = mapped_column(Integer, default=0)
    result: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str | None] = mapped_column(String, nullable=True)
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


class SecurityEvidence(Base):
    __tablename__ = "security_evidence"
    __table_args__ = (Index("ix_security_evidence_run", "run_id"),
                      Index("ix_security_evidence_asset", "asset"),
                      Index("ix_security_evidence_program", "program_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(Integer, ForeignKey("security_check_runs.id"))
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    check_name: Mapped[str] = mapped_column(String, default="")
    asset: Mapped[str] = mapped_column(String, default="")
    url: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="security")
    description: Mapped[str] = mapped_column(Text, default="")
    raw_data: Mapped[str] = mapped_column(Text, default="")
    parsed_data: Mapped[str] = mapped_column(Text, default="{}")
    severity: Mapped[str] = mapped_column(String, default="informational")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (Index("ix_security_finding_run", "run_id"),
                      Index("ix_security_finding_severity", "severity"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(Integer, ForeignKey("security_check_runs.id"))
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String, default="informational")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    asset: Mapped[str] = mapped_column(String, default="")
    endpoint: Mapped[str] = mapped_column(String, default="")
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cwe: Mapped[str] = mapped_column(String, default="")
    cvss: Mapped[str] = mapped_column(String, default="")
    remediation: Mapped[str] = mapped_column(Text, default="")
    references: Mapped[str] = mapped_column(Text, default="[]")
    workflow_status: Mapped[str] = mapped_column(String, default="new")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class SecurityRecommendation(Base):
    __tablename__ = "security_recommendations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_name: Mapped[str] = mapped_column(String, default="")
    asset: Mapped[str] = mapped_column(String, default="")
    title: Mapped[str] = mapped_column(String, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[str] = mapped_column(String, default="medium")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class SecurityRule(Base):
    __tablename__ = "security_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    check_name: Mapped[str] = mapped_column(String, default="")
    rule_id: Mapped[str] = mapped_column(String, default="")
    title: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String, default="informational")
    remediation: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[str] = mapped_column(String, default="")
    cvss: Mapped[str] = mapped_column(String, default="")
    references: Mapped[str] = mapped_column(Text, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)


class CheckResult(Base):
    __tablename__ = "security_check_results"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(Integer, ForeignKey("security_check_runs.id"))
    check_name: Mapped[str] = mapped_column(String, default="")
    asset: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="unknown")
    score: Mapped[int] = mapped_column(Integer, default=0)
    details: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class SecurityEvidenceAttachment(Base):
    __tablename__ = "security_evidence_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[int] = mapped_column(Integer, ForeignKey("security_evidence.id"))
    kind: Mapped[str] = mapped_column(String, default="file")
    path: Mapped[str] = mapped_column(String, default="")
    digest: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Meta(Base):
    __tablename__ = "meta"
    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (Index("ix_alert_ack", "acknowledged"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    rule: Mapped[str] = mapped_column(String)
    severity: Mapped[str] = mapped_column(String, default="medium")
    message: Mapped[str] = mapped_column(Text)
    host: Mapped[str | None] = mapped_column(String, nullable=True)
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    group: Mapped[str] = mapped_column(String, default="default")
    owner: Mapped[str | None] = mapped_column(String, nullable=True)
    dedup_key: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class WorkerNode(Base):
    __tablename__ = "worker_nodes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    worker_id: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="idle")
    load: Mapped[int] = mapped_column(Integer, default=0)
    capacity: Mapped[int] = mapped_column(Integer, default=1)
    last_heartbeat: Mapped[str] = mapped_column(String, default=_now)
    registered_at: Mapped[str] = mapped_column(String, default=_now)
    meta: Mapped[str] = mapped_column(Text, default="{}")


class LoginHistory(Base):
    __tablename__ = "login_history"
    __table_args__ = (Index("ix_login_user", "username"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String)
    ts: Mapped[str] = mapped_column(String, default=_now)
    ip: Mapped[str] = mapped_column(String, default="")
    user_agent: Mapped[str] = mapped_column(String, default="")
    ok: Mapped[bool] = mapped_column(Boolean, default=True)
    reason: Mapped[str] = mapped_column(String, default="")


class ApiKeyMeta(Base):
    __tablename__ = "api_key_meta"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_prefix: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    scopes: Mapped[str] = mapped_column(Text, default="[]")
    expires_at: Mapped[str | None] = mapped_column(String, nullable=True)
    rotated_from: Mapped[str | None] = mapped_column(String, nullable=True)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class EvidenceAttachment(Base):
    __tablename__ = "evidence_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[int] = mapped_column(Integer, nullable=False)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    filename: Mapped[str] = mapped_column(String)
    path: Mapped[str] = mapped_column(String)
    sha256: Mapped[str] = mapped_column(String, default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ReportMeta(Base):
    __tablename__ = "report_meta"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    path: Mapped[str] = mapped_column(String)
    fmt: Mapped[str] = mapped_column(String, default="json")
    status: Mapped[str] = mapped_column(String, default="draft")
    approved_by: Mapped[str | None] = mapped_column(String, nullable=True)
    signed: Mapped[bool] = mapped_column(Boolean, default=False)
    signature: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    settings: Mapped[str] = mapped_column(Text, default="{}")
    policy: Mapped[str] = mapped_column(Text, default="{}")
    quotas: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class TenantUsage(Base):
    __tablename__ = "tenant_usage"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    tenant_id: Mapped[int] = mapped_column(Integer, nullable=False)
    metric: Mapped[str] = mapped_column(String)
    value: Mapped[float] = mapped_column(Float, default=0.0)
    ts: Mapped[str] = mapped_column(String, default=_now)


class FingerprintHistory(Base):
    __tablename__ = "fingerprint_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    service: Mapped[str] = mapped_column(String)
    version: Mapped[str] = mapped_column(String, default="1.0")
    action: Mapped[str] = mapped_column(String)
    detail: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AlertRule(Base):
    __tablename__ = "alert_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    condition: Mapped[str] = mapped_column(Text, default="{}")
    severity: Mapped[str] = mapped_column(String, default="medium")
    suppressed: Mapped[bool] = mapped_column(Boolean, default=False)
    group: Mapped[str] = mapped_column(String, default="default")
    dedup_key: Mapped[str] = mapped_column(String, default="")
    owner: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Task(Base):
    """Durable distributed task definition (queue + scheduler)."""
    __tablename__ = "tasks"
    __table_args__ = (Index("ix_task_status", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    queue: Mapped[str] = mapped_column(String, default="default")
    payload: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String, default="queued")  # queued|running|done|failed|dead
    priority: Mapped[int] = mapped_column(Integer, default=0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    run_at: Mapped[str] = mapped_column(String, default=_now)
    worker: Mapped[str | None] = mapped_column(String, nullable=True)
    heartbeat_at: Mapped[str | None] = mapped_column(String, nullable=True)
    result: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class TaskRun(Base):
    __tablename__ = "task_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_id: Mapped[int] = mapped_column(Integer, ForeignKey("tasks.id"))
    worker: Mapped[str] = mapped_column(String)
    status: Mapped[str] = mapped_column(String)  # started|done|failed
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    error: Mapped[str | None] = mapped_column(String, nullable=True)


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    cron: Mapped[str] = mapped_column(String, nullable=False)
    task_name: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[str] = mapped_column(Text, default="{}")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run: Mapped[str | None] = mapped_column(String, nullable=True)
    next_run: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class SsoConfig(Base):
    __tablename__ = "sso_configs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    provider: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(String, default="oidc")  # oidc|saml
    config: Mapped[str] = mapped_column(Text, default="{}")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class WebAuthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String, nullable=False)
    credential_id: Mapped[str] = mapped_column(String, nullable=False)
    public_key: Mapped[str] = mapped_column(Text, default="")
    counter: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IntelCache(Base):
    __tablename__ = "intel_cache"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, nullable=False)
    data: Mapped[str] = mapped_column(Text, default="{}")
    fetched_at: Mapped[str] = mapped_column(String, default=_now)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    domain: Mapped[str] = mapped_column(String, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


# Backward-compatible alias: the legacy ``Org`` model is consolidated into
# ``Organization`` (single canonical ``organizations`` table).
Org = Organization


class Program(Base):
    __tablename__ = "programs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    platform: Mapped[str] = mapped_column(String, default="private")
    url: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="active")
    notes: Mapped[str] = mapped_column(Text, default="")
    scope_version: Mapped[int] = mapped_column(Integer, default=1)
    org_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class ScopeRule(Base):
    __tablename__ = "scope_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"))
    kind: Mapped[str] = mapped_column(String, default="allow")
    target_type: Mapped[str] = mapped_column(String, default="domain")
    value: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, default="manual")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ResearchNote(Base):
    __tablename__ = "research_notes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"))
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    body: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ProgramHistory(Base):
    __tablename__ = "program_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"))
    event: Mapped[str] = mapped_column(String)
    actor: Mapped[str] = mapped_column(String, default="system")
    payload: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ProgramMember(Base):
    __tablename__ = "program_members"
    __table_args__ = (UniqueConstraint("program_id", "user_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"))
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id"))
    role: Mapped[str] = mapped_column(String, default="researcher")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IntelligenceRecord(Base):
    __tablename__ = "intelligence_records"
    __table_args__ = (Index("ix_intel_asset", "program_id", "kind", "asset_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, default="")
    kind: Mapped[str] = mapped_column(String)
    source: Mapped[str] = mapped_column(String, default="manual")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    data: Mapped[str] = mapped_column(Text, default="{}")
    fetched_at: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class WhoisRecord(Base):
    __tablename__ = "whois_records"
    __table_args__ = (Index("ix_whois_program_domain", "program_id", "domain"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, default="rdap")
    registrar: Mapped[str] = mapped_column(String, default="")
    registrant_org: Mapped[str] = mapped_column(String, default="")
    registrant_country: Mapped[str] = mapped_column(String, default="")
    abuse_email: Mapped[str] = mapped_column(String, default="")
    abuse_phone: Mapped[str] = mapped_column(String, default="")
    nameservers: Mapped[str] = mapped_column(Text, default="[]")
    statuses: Mapped[str] = mapped_column(Text, default="[]")
    events: Mapped[str] = mapped_column(Text, default="[]")
    raw_data: Mapped[str] = mapped_column(Text, default="{}")
    confidence: Mapped[int] = mapped_column(Integer, default=90)
    fetched_at: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class NetworkAsset(Base):
    __tablename__ = "network_assets"
    __table_args__ = (Index("ix_network_asset_program", "program_id", "asset_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    asset_type: Mapped[str] = mapped_column(String, default="host")
    asn: Mapped[str] = mapped_column(String, default="")
    org: Mapped[str] = mapped_column(String, default="")
    cloud: Mapped[str] = mapped_column(String, default="")
    cdn: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="network")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    asset_metadata: Mapped[str] = mapped_column(Text, default="{}")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class PortObservation(Base):
    __tablename__ = "port_observations"
    __table_args__ = (Index("ix_port_asset", "program_id", "asset_value", "port"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    ip: Mapped[str] = mapped_column(String, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String, default="tcp")
    service: Mapped[str] = mapped_column(String, default="")
    banner: Mapped[str] = mapped_column(Text, default="")
    version: Mapped[str] = mapped_column(String, default="")
    tls_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    tls_subject: Mapped[str] = mapped_column(String, default="")
    tls_issuer: Mapped[str] = mapped_column(String, default="")
    response_hash: Mapped[str] = mapped_column(String, default="")
    raw_data: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String, default="network")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class ServiceFingerprint(Base):
    __tablename__ = "service_fingerprints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String, default="tcp")
    service: Mapped[str] = mapped_column(String, default="")
    version: Mapped[str] = mapped_column(String, default="")
    fingerprint: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String, default="network")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class NetworkTimeline(Base):
    __tablename__ = "network_timeline"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    event: Mapped[str] = mapped_column(String, nullable=False)
    old_value: Mapped[str] = mapped_column(String, default="")
    new_value: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="network")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class PortScan(Base):
    __tablename__ = "port_scans"
    __table_args__ = (Index("ix_port_scan_asset", "program_id", "asset_value", "ip", "port"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    ip: Mapped[str] = mapped_column(String, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String, default="tcp")
    state: Mapped[str] = mapped_column(String, default="open")
    service: Mapped[str] = mapped_column(String, default="")
    version: Mapped[str] = mapped_column(String, default="")
    tls_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class NetworkService(Base):
    __tablename__ = "network_services"
    __table_args__ = (Index("ix_network_service_asset", "program_id", "asset_value", "service"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    ip: Mapped[str] = mapped_column(String, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String, default="tcp")
    service: Mapped[str] = mapped_column(String, default="")
    category: Mapped[str] = mapped_column(String, default="other")
    version: Mapped[str] = mapped_column(String, default="")
    risk_level: Mapped[str] = mapped_column(String, default="informational")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source: Mapped[str] = mapped_column(String, default="network")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class BannerEvidence(Base):
    __tablename__ = "banner_evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    ip: Mapped[str] = mapped_column(String, default="")
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    protocol: Mapped[str] = mapped_column(String, default="tcp")
    raw: Mapped[str] = mapped_column(Text, default="")
    digest: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="network")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ServiceVersion(Base):
    __tablename__ = "service_versions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    service: Mapped[str] = mapped_column(String, default="")
    product: Mapped[str] = mapped_column(String, default="")
    version: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source: Mapped[str] = mapped_column(String, default="network")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class NetworkExposure(Base):
    __tablename__ = "network_exposures"
    __table_args__ = (Index("ix_network_exposure_asset", "program_id", "asset_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    exposure_type: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, default="informational")
    score: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String, default="network")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class EmailInfrastructure(Base):
    __tablename__ = "email_infrastructure"
    __table_args__ = (Index("ix_email_infra_domain", "program_id", "domain"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)
    mx: Mapped[str] = mapped_column(Text, default="[]")
    spf: Mapped[str] = mapped_column(Text, default="")
    dmarc: Mapped[str] = mapped_column(Text, default="")
    dkim: Mapped[str] = mapped_column(Text, default="[]")
    bimi: Mapped[str] = mapped_column(Text, default="")
    provider: Mapped[str] = mapped_column(String, default="")
    policy: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="dns")
    confidence: Mapped[int] = mapped_column(Integer, default=80)
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class DomainMetadata(Base):
    __tablename__ = "domain_metadata"
    __table_args__ = (Index("ix_domain_metadata_domain", "program_id", "domain"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)
    registrar: Mapped[str] = mapped_column(String, default="")
    registrant_org: Mapped[str] = mapped_column(String, default="")
    country: Mapped[str] = mapped_column(String, default="")
    asn: Mapped[str] = mapped_column(String, default="")
    org: Mapped[str] = mapped_column(String, default="")
    cloud: Mapped[str] = mapped_column(String, default="")
    cdn: Mapped[str] = mapped_column(String, default="")
    details: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String, default="rdap+dns")
    confidence: Mapped[int] = mapped_column(Integer, default=80)
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class WhoisHistory(Base):
    __tablename__ = "whois_history"
    __table_args__ = (Index("ix_whois_history_domain", "program_id", "domain"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)
    registrar: Mapped[str] = mapped_column(String, default="")
    registrant_org: Mapped[str] = mapped_column(String, default="")
    country: Mapped[str] = mapped_column(String, default="")
    nameservers: Mapped[str] = mapped_column(Text, default="[]")
    statuses: Mapped[str] = mapped_column(Text, default="[]")
    events: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(String, default="rdap")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class MailSecurityFinding(Base):
    __tablename__ = "mail_security_findings"
    __table_args__ = (Index("ix_mail_finding_domain", "program_id", "domain", "check"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)
    check: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, default="informational")
    score: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    source: Mapped[str] = mapped_column(String, default="dns")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class WebParameter(Base):
    __tablename__ = "web_parameters"
    __table_args__ = (
        Index("ix_web_parameter_asset", "program_id", "asset_value"),
        Index("ix_web_parameter_class", "program_id", "parameter_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    url: Mapped[str] = mapped_column(Text, default="")
    method: Mapped[str] = mapped_column(String, default="GET")
    name: Mapped[str] = mapped_column(String, nullable=False)
    location: Mapped[str] = mapped_column(String, default="query")
    parameter_type: Mapped[str] = mapped_column(String, default="other")
    value_hash: Mapped[str] = mapped_column(String, default="")
    sample: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="web")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class RobotsEntry(Base):
    __tablename__ = "robots_entries"
    __table_args__ = (
        Index("ix_robots_entry_asset", "program_id", "asset_value"),
        UniqueConstraint("program_id", "asset_value", "path", "entry_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    path: Mapped[str] = mapped_column(Text, default="")
    entry_type: Mapped[str] = mapped_column(String, default="disallow")
    description: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="robots")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class SitemapURL(Base):
    __tablename__ = "sitemap_urls"
    __table_args__ = (
        Index("ix_sitemap_url_asset", "program_id", "asset_value"),
        UniqueConstraint("program_id", "asset_value", "url"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    url: Mapped[str] = mapped_column(Text, nullable=False)
    priority: Mapped[str] = mapped_column(String, default="")
    lastmod: Mapped[str] = mapped_column(String, default="")
    change_frequency: Mapped[str] = mapped_column(String, default="")
    change_type: Mapped[str] = mapped_column(String, default="new")
    previous_lastmod: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="sitemap")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class FaviconFingerprint(Base):
    __tablename__ = "favicon_fingerprints"
    __table_args__ = (
        Index("ix_favicon_asset", "program_id", "asset_value"),
        UniqueConstraint("program_id", "asset_value", "sha256"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    url: Mapped[str] = mapped_column(Text, default="")
    sha256: Mapped[str] = mapped_column(String, default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    content_type: Mapped[str] = mapped_column(String, default="")
    technology: Mapped[str] = mapped_column(Text, default="[]")
    related_domains: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(String, default="favicon")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class TechnologyStack(Base):
    __tablename__ = "technology_stacks"
    __table_args__ = (
        Index("ix_technology_stack_asset", "program_id", "asset_value"),
        UniqueConstraint("program_id", "asset_value", "name", "category"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    category: Mapped[str] = mapped_column(String, default="framework")
    version: Mapped[str] = mapped_column(String, default="")
    method: Mapped[str] = mapped_column(String, default="signature")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source: Mapped[str] = mapped_column(String, default="web")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class DnsRecord(Base):
    __tablename__ = "dns_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    record_type: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    value: Mapped[str] = mapped_column(Text, default="")
    ttl: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String, default="resolver")
    batch: Mapped[str] = mapped_column(String, default="")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class CertRecord(Base):
    __tablename__ = "cert_records"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    serial: Mapped[str] = mapped_column(String, default="")
    subject: Mapped[str] = mapped_column(String, default="")
    issuer: Mapped[str] = mapped_column(String, default="")
    sans: Mapped[str] = mapped_column(Text, default="[]")
    not_before: Mapped[str] = mapped_column(String, default="")
    not_after: Mapped[str] = mapped_column(String, default="")
    sha256: Mapped[str] = mapped_column(String, default="")
    pem: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String, default="tls")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class TechHit(Base):
    __tablename__ = "tech_hits"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    name: Mapped[str] = mapped_column(String)
    category: Mapped[str] = mapped_column(String, default="other")
    version: Mapped[str] = mapped_column(String, default="")
    method: Mapped[str] = mapped_column(String, default="signature")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class AssetRelation(Base):
    __tablename__ = "asset_relations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    src_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    src_type: Mapped[str] = mapped_column(String)
    src_value: Mapped[str] = mapped_column(String)
    dst_type: Mapped[str] = mapped_column(String)
    dst_value: Mapped[str] = mapped_column(String)
    relation: Mapped[str] = mapped_column(String)
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AssetTimeline(Base):
    __tablename__ = "asset_timeline"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String)
    event: Mapped[str] = mapped_column(String)
    old_value: Mapped[str] = mapped_column(Text, default="")
    new_value: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String, default="manual")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IntelligenceScore(Base):
    __tablename__ = "intelligence_scores"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_value: Mapped[str] = mapped_column(String)
    exposure: Mapped[int] = mapped_column(Integer, default=0)
    tech_risk: Mapped[int] = mapped_column(Integer, default=0)
    importance: Mapped[int] = mapped_column(Integer, default=0)
    auth_presence: Mapped[int] = mapped_column(Integer, default=0)
    sensitivity: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int] = mapped_column(Integer, default=0)
    reasons: Mapped[str] = mapped_column(Text, default="[]")
    computed_at: Mapped[str] = mapped_column(String, default=_now)


class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (UniqueConstraint("program_id", "value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    value: Mapped[str] = mapped_column(String, nullable=False)
    type: Mapped[str] = mapped_column(String, default="subdomain")
    owner: Mapped[str] = mapped_column(String, default="")
    criticality: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String, default="active")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    details: Mapped[str] = mapped_column(Text, default="{}")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)


class AssetTag(Base):
    __tablename__ = "asset_tags"
    __table_args__ = (UniqueConstraint("program_id", "asset_value", "tag",
                                       "source"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    tag: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, default="manual")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AssetHistory(Base):
    __tablename__ = "asset_history"
    __table_args__ = (Index("ix_ahistory_program", "program_id",
                            "asset_value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    event: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class DnsCache(Base):
    __tablename__ = "dns_cache"
    __table_args__ = (UniqueConstraint("host", "rtype", "value"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host: Mapped[str] = mapped_column(String, nullable=False)
    rtype: Mapped[str] = mapped_column(String)
    value: Mapped[str] = mapped_column(String)
    ttl: Mapped[int] = mapped_column(Integer, default=0)
    source: Mapped[str] = mapped_column(String, default="resolver")
    fetched_at: Mapped[str] = mapped_column(String, default=_now)


class IpInfo(Base):
    __tablename__ = "ip_info"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ip: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    asn: Mapped[str] = mapped_column(String, default="")
    org: Mapped[str] = mapped_column(String, default="")
    cloud: Mapped[str] = mapped_column(String, default="")
    cdn: Mapped[str] = mapped_column(String, default="")
    country: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="offline")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class WebUrl(Base):
    __tablename__ = "web_urls"
    __table_args__ = (Index("ix_weburl_program", "program_id", "url"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, default="GET")
    status: Mapped[int] = mapped_column(Integer, default=0)
    content_type: Mapped[str] = mapped_column(String, default="")
    depth: Mapped[int] = mapped_column(Integer, default=0)
    params: Mapped[str] = mapped_column(Text, default="[]")
    forms: Mapped[str] = mapped_column(Text, default="[]")
    headers: Mapped[str] = mapped_column(Text, default="{}")
    response_hash: Mapped[str] = mapped_column(String, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    source: Mapped[str] = mapped_column(String, default="crawl")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class CrawlJob(Base):
    __tablename__ = "crawl_jobs"
    __table_args__ = (Index("ix_crawljob_program", "program_id", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    seed: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="queued")
    config: Mapped[str] = mapped_column(Text, default="{}")
    pages: Mapped[int] = mapped_column(Integer, default=0)
    urls: Mapped[int] = mapped_column(Integer, default=0)
    params: Mapped[int] = mapped_column(Integer, default=0)
    forms: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class CrawlUrl(Base):
    __tablename__ = "crawl_urls"
    __table_args__ = (
        UniqueConstraint("job_id", "url", name="uq_crawlurl_job_url"),
        Index("ix_crawlurl_job", "job_id", "status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("crawl_jobs.id"), nullable=False)
    url: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, default="GET")
    status: Mapped[int] = mapped_column(Integer, default=0)
    content_type: Mapped[str] = mapped_column(String, default="")
    depth: Mapped[int] = mapped_column(Integer, default=0)
    priority: Mapped[int] = mapped_column(Integer, default=50)
    discovered_from: Mapped[str] = mapped_column(String, default="seed")
    response_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    request_headers: Mapped[str] = mapped_column(Text, default="{}")
    response_headers: Mapped[str] = mapped_column(Text, default="{}")
    body_sha256: Mapped[str] = mapped_column(String, default="")
    body_size: Mapped[int] = mapped_column(Integer, default=0)
    body: Mapped[str] = mapped_column(Text, default="")
    dom_snapshot: Mapped[str] = mapped_column(Text, default="")
    error: Mapped[str] = mapped_column(Text, default="")
    fetched_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class CrawlParam(Base):
    __tablename__ = "crawl_params"
    __table_args__ = (
        UniqueConstraint("url_id", "name", "location",
                         name="uq_crawlparam_url_name_location"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("crawl_urls.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    location: Mapped[str] = mapped_column(String, default="query")
    value_sample: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class CrawlForm(Base):
    __tablename__ = "crawl_forms"
    __table_args__ = (
        UniqueConstraint("url_id", "action", "method", name="uq_crawlform"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url_id: Mapped[int] = mapped_column(ForeignKey("crawl_urls.id"), nullable=False)
    action: Mapped[str] = mapped_column(String, default="")
    method: Mapped[str] = mapped_column(String, default="GET")
    fields: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class CrawlSession(Base):
    __tablename__ = "crawl_sessions"
    __table_args__ = (UniqueConstraint("program_id", "name",
                                       name="uq_crawlsession_program_name"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    cookies_encrypted: Mapped[str] = mapped_column(Text, default="")
    storage_state_encrypted: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class HttpObservation(Base):
    __tablename__ = "http_observations"
    __table_args__ = (
        Index("ix_httpobs_program", "program_id", "kind"),
        UniqueConstraint("url_id", "kind", "key", "rule_id",
                         name="uq_httpobs_url_kind_key_rule"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url_id: Mapped[int] = mapped_column(ForeignKey("crawl_urls.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    key: Mapped[str] = mapped_column(String, default="")
    value: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String, default="info")
    rule_id: Mapped[str] = mapped_column(String, default="")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class HttpBaseline(Base):
    __tablename__ = "http_baselines"
    __table_args__ = (Index("ix_httpbase_program", "program_id", "url_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url_id: Mapped[int] = mapped_column(ForeignKey("crawl_urls.id"), nullable=False)
    status: Mapped[int] = mapped_column(Integer, default=0)
    headers_hash: Mapped[str] = mapped_column(String, default="")
    body_hash: Mapped[str] = mapped_column(String, default="")
    content_length: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class HttpDiff(Base):
    __tablename__ = "http_diffs"
    __table_args__ = (Index("ix_httpdiff_program", "program_id", "baseline_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    baseline_id: Mapped[int] = mapped_column(
        ForeignKey("http_baselines.id"), nullable=False)
    current_id: Mapped[int] = mapped_column(
        ForeignKey("http_baselines.id"), nullable=False)
    changed_fields: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Endpoint(Base):
    __tablename__ = "endpoints"
    __table_args__ = (
        UniqueConstraint("program_id", "method", "path", "source",
                         name="uq_endpoint_program_method_path_source"),
        Index("ix_endpoint_program", "program_id", "source"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    web_url_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_urls.id"), nullable=True)
    method: Mapped[str] = mapped_column(String, default="GET")
    path: Mapped[str] = mapped_column(String, nullable=False)
    params: Mapped[str] = mapped_column(Text, default="[]")
    auth: Mapped[str] = mapped_column(String, default="unknown")
    response_types: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(String, default="crawler")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Parameter(Base):
    __tablename__ = "parameters"
    __table_args__ = (
        UniqueConstraint("program_id", "web_url_id", "name", "location",
                         name="uq_parameter_program_url_name_location"),
        Index("ix_parameter_program", "program_id", "location"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    web_url_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_urls.id"), nullable=True)
    crawl_url_id: Mapped[int | None] = mapped_column(
        ForeignKey("crawl_urls.id"), nullable=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    location: Mapped[str] = mapped_column(String, default="query")
    value_sample: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="crawler")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ParameterIntel(Base):
    __tablename__ = "parameter_intel"
    __table_args__ = (
        UniqueConstraint("program_id", "endpoint", "name", "location",
                         name="uq_parameter_intel_program_endpoint_name_loc"),
        Index("ix_parameter_intel_program", "program_id", "risk"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    web_url_id: Mapped[int | None] = mapped_column(
        ForeignKey("web_urls.id"), nullable=True)
    crawl_url_id: Mapped[int | None] = mapped_column(
        ForeignKey("crawl_urls.id"), nullable=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    location: Mapped[str] = mapped_column(String, default="query")
    endpoint: Mapped[str] = mapped_column(String, default="")
    method: Mapped[str] = mapped_column(String, default="GET")
    datatype: Mapped[str] = mapped_column(String, default="unknown")
    risk: Mapped[str] = mapped_column(String, default="low")
    category: Mapped[str] = mapped_column(String, default="other")
    source: Mapped[str] = mapped_column(String, default="crawler")
    value_sample: Mapped[str] = mapped_column(String, default="")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ReconSource(Base):
    __tablename__ = "recon_sources"
    __table_args__ = (Index("ix_reconsource_program", "program_id", "kind"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    query: Mapped[str] = mapped_column(String, default="")
    result_count: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String, default="running")
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    error: Mapped[str] = mapped_column(Text, default="")


class ReconResult(Base):
    __tablename__ = "recon_results"
    __table_args__ = (Index("ix_reconresult_source", "source_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("recon_sources.id"),
                                           nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    asset_value: Mapped[str] = mapped_column(String, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    raw: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IpAsset(Base):
    __tablename__ = "ip_assets"
    __table_args__ = (Index("ix_ipasset_program", "program_id", "ip"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    ip: Mapped[str] = mapped_column(String, nullable=False)
    asn: Mapped[str] = mapped_column(String, default="")
    org: Mapped[str] = mapped_column(String, default="")
    ports: Mapped[str] = mapped_column(Text, default="[]")
    services: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(String, default="recon")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class JsFile(Base):
    __tablename__ = "js_files"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url_id: Mapped[int | None] = mapped_column(
        ForeignKey("crawl_urls.id"), nullable=True)
    url: Mapped[str] = mapped_column(String)
    sha256: Mapped[str] = mapped_column(String, default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    source_map: Mapped[str] = mapped_column(String, default="")
    source_map_url: Mapped[str] = mapped_column(String, default="")
    source_map_data: Mapped[str] = mapped_column(Text, default="{}")
    endpoints: Mapped[str] = mapped_column(Text, default="[]")
    secrets: Mapped[str] = mapped_column(Text, default="[]")
    libraries: Mapped[str] = mapped_column(Text, default="[]")
    body_encrypted: Mapped[str] = mapped_column(Text, default="")
    parsed_at: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class JsEndpoint(Base):
    __tablename__ = "js_endpoints"
    __table_args__ = (
        Index("ix_jsendpoint_program", "program_id", "js_file_id"),
        UniqueConstraint("js_file_id", "method", "url", "line",
                         name="uq_jsendpoint_file_method_url_line"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    js_file_id: Mapped[int] = mapped_column(ForeignKey("js_files.id"), nullable=False)
    method: Mapped[str] = mapped_column(String, default="GET")
    url: Mapped[str] = mapped_column(String)
    params: Mapped[str] = mapped_column(Text, default="[]")
    line: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class JsSecret(Base):
    __tablename__ = "js_secrets"
    __table_args__ = (
        Index("ix_jssecret_program", "program_id", "js_file_id"),
        UniqueConstraint("js_file_id", "kind", "value_hash", "line",
                         name="uq_jssecret_file_kind_hash_line"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    js_file_id: Mapped[int] = mapped_column(ForeignKey("js_files.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String)
    value_hash: Mapped[str] = mapped_column(String)
    redacted_preview: Mapped[str] = mapped_column(String, default="")
    entropy: Mapped[float] = mapped_column(Float, default=0.0)
    line: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class JsLibrary(Base):
    __tablename__ = "js_libraries"
    __table_args__ = (
        Index("ix_jslibrary_program", "program_id", "js_file_id"),
        UniqueConstraint("js_file_id", "name", "version", "source",
                         name="uq_jslibrary_file_name_version_source"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    js_file_id: Mapped[int] = mapped_column(ForeignKey("js_files.id"), nullable=False)
    name: Mapped[str] = mapped_column(String)
    version: Mapped[str] = mapped_column(String, default="")
    source: Mapped[str] = mapped_column(String, default="source")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class JsDomFinding(Base):
    __tablename__ = "js_dom_findings"
    __table_args__ = (
        Index("ix_jsdom_program", "program_id", "js_file_id"),
        UniqueConstraint("js_file_id", "type", "name", "line",
                         name="uq_jsdom_file_type_name_line"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    js_file_id: Mapped[int] = mapped_column(ForeignKey("js_files.id"), nullable=False)
    type: Mapped[str] = mapped_column(String)
    name: Mapped[str] = mapped_column(String)
    vector: Mapped[str] = mapped_column(String, default="")
    line: Mapped[int] = mapped_column(Integer, default=0)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    spec_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source: Mapped[str] = mapped_column(String, default="crawl")
    method: Mapped[str] = mapped_column(String, default="GET")
    path: Mapped[str] = mapped_column(String)
    params: Mapped[str] = mapped_column(Text, default="[]")
    auth: Mapped[str] = mapped_column(String, default="unknown")
    auth_type: Mapped[str] = mapped_column(String, default="unknown")
    response_types: Mapped[str] = mapped_column(Text, default="[]")
    responses: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ApiSpec(Base):
    __tablename__ = "api_specs"
    __table_args__ = (Index("ix_apispec_program", "program_id", "format"),
                      UniqueConstraint("program_id", "source", "content_hash",
                                       name="uq_apispec_program_source_hash"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    format: Mapped[str] = mapped_column(String, nullable=False)
    source: Mapped[str] = mapped_column(String, default="")
    content_hash: Mapped[str] = mapped_column(String, default="")
    imported_at: Mapped[str] = mapped_column(String, default=_now)


class ApiGraphQL(Base):
    __tablename__ = "api_graphql"
    __table_args__ = (Index("ix_apigraphql_endpoint", "endpoint_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id"),
                                             nullable=False)
    schema_hash: Mapped[str] = mapped_column(String, default="")
    types: Mapped[str] = mapped_column(Text, default="[]")
    queries: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ApiTest(Base):
    __tablename__ = "api_tests"
    __table_args__ = (Index("ix_apitest_program", "program_id", "kind"),
                      Index("ix_apitest_endpoint", "endpoint_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id"),
                                             nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="negative")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AuthProfile(Base):
    __tablename__ = "auth_profiles"
    __table_args__ = (Index("ix_authprofile_program", "program_id", "role"),
                      UniqueConstraint("program_id", "name",
                                       name="uq_authprofile_program_name"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    role: Mapped[str] = mapped_column(String, default="user")
    user_ref: Mapped[str] = mapped_column(String, default="")
    cookies_encrypted: Mapped[str] = mapped_column(Text, default="")
    storage_state_encrypted: Mapped[str] = mapped_column(Text, default="")
    scopes: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AccessTest(Base):
    __tablename__ = "access_tests"
    __table_args__ = (Index("ix_accesstest_program", "program_id", "kind"),
                      Index("ix_accesstest_endpoint", "endpoint_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id"),
                                             nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="negative")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class PermissionMap(Base):
    __tablename__ = "permission_map"
    __table_args__ = (Index("ix_permissionmap_program", "program_id", "role"),
                      UniqueConstraint("program_id", "endpoint_id", "role",
                                       "method",
                                       name="uq_permissionmap_endpoint_role_method"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("api_endpoints.id"),
                                             nullable=False)
    role: Mapped[str] = mapped_column(String, default="user")
    method: Mapped[str] = mapped_column(String, default="GET")
    allowed: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String, default="unknown")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AuthFlow(Base):
    __tablename__ = "auth_flows"
    __table_args__ = (Index("ix_authflow_program", "program_id", "kind"),
                      Index("ix_authflow_url", "program_id", "url"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    url: Mapped[str] = mapped_column(String, default="")
    steps: Mapped[str] = mapped_column(Text, default="[]")
    observed_at: Mapped[str] = mapped_column(String, default=_now)


class AuthObservation(Base):
    __tablename__ = "auth_observations"
    __table_args__ = (Index("ix_auttobs_program", "program_id", "rule"),
                      Index("ix_auttobs_flow", "flow_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    flow_id: Mapped[int] = mapped_column(ForeignKey("auth_flows.id"),
                                         nullable=False)
    rule: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, default="low")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class JwtAnalysis(Base):
    __tablename__ = "jwt_analysis"
    __table_args__ = (Index("ix_jwt_hash", "token_hash"),
                      UniqueConstraint("token_hash", name="uq_jwt_token_hash"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    token_hash: Mapped[str] = mapped_column(String, nullable=False)
    alg: Mapped[str] = mapped_column(String, default="")
    claims: Mapped[str] = mapped_column(Text, default="{}")
    signature_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    issues: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class VulnCandidate(Base):
    __tablename__ = "vuln_candidates"
    __table_args__ = (Index("ix_vulncand_program_class", "program_id", "class"),
                      Index("ix_vulncand_status", "program_id", "status"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    vuln_class: Mapped[str] = mapped_column("class", String, nullable=False)
    location: Mapped[str] = mapped_column(String, default="")
    rule: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[str] = mapped_column(String, default="low")
    status: Mapped[str] = mapped_column(String, default="candidate")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class VulnPayload(Base):
    __tablename__ = "vuln_payloads"
    __table_args__ = (Index("ix_vulnpayload_candidate", "candidate_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    candidate_id: Mapped[int] = mapped_column(ForeignKey("vuln_candidates.id"),
                                              nullable=False)
    payload_id: Mapped[str] = mapped_column(String, default="")
    context: Mapped[str] = mapped_column(String, default="")
    result: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class VulnEvidence(Base):
    __tablename__ = "vuln_evidence"
    __table_args__ = (Index("ix_vulnevid_candidate", "candidate_id"),
                      Index("ix_vulnevid_hash", "evidence_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    candidate_id: Mapped[int] = mapped_column(ForeignKey("vuln_candidates.id"),
                                              nullable=False)
    evidence_id: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class BrowserSession(Base):
    __tablename__ = "browser_sessions"
    __table_args__ = (Index("ix_browsersess_program", "program_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    profile_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_state: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class BrowserRun(Base):
    __tablename__ = "browser_runs"
    __table_args__ = (Index("ix_browserrun_session", "session_id"),
                      Index("ix_browserrun_status", "status"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("browser_sessions.id"),
                                            nullable=False)
    workflow_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String, default="running")
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


class BrowserEvent(Base):
    __tablename__ = "browser_events"
    __table_args__ = (Index("ix_browserevent_run", "run_id", "kind"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[int] = mapped_column(ForeignKey("browser_runs.id"),
                                        nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[str] = mapped_column(Text, default="{}")
    evidence_id: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Workflow(Base):
    __tablename__ = "workflows"
    __table_args__ = (Index("ix_workflow_program", "program_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    steps: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class HuntSession(Base):
    """Guided hunt orchestration session with phase tracking and command assistance."""
    __tablename__ = "hunt_sessions"
    __table_args__ = (
        Index("ix_hunt_session_program", "program_id"),
        Index("ix_hunt_session_status", "program_id", "status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    root_domain: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="active")  # active, paused, completed, failed
    current_phase: Mapped[str] = mapped_column(String, default="recon")  # recon, map, intel, test, validate, report
    completed_phases: Mapped[str] = mapped_column(Text, default="[]")
    phase_data: Mapped[str] = mapped_column(Text, default="{}")
    config: Mapped[str] = mapped_column(Text, default="{}")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


class HuntPhase(Base):
    """Individual phase execution record within a hunt session."""
    __tablename__ = "hunt_phases"
    __table_args__ = (
        Index("ix_hunt_phase_session", "session_id"),
        Index("ix_hunt_phase_name", "session_id", "name"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    session_id: Mapped[int] = mapped_column(Integer, ForeignKey("hunt_sessions.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending")  # pending, running, completed, failed, skipped
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    result: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str | None] = mapped_column(String, nullable=True)
    command_hint: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    order: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class Validation(Base):
    __tablename__ = "validations"
    __table_args__ = (Index("ix_validation_candidate", "candidate_id"),
                      Index("ix_validation_program_status", "program_id",
                            "status"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    candidate_id: Mapped[int] = mapped_column(ForeignKey("vuln_candidates.id"),
                                              nullable=False)
    status: Mapped[str] = mapped_column(String, default="running")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


class ValidationRun(Base):
    __tablename__ = "validation_runs"
    __table_args__ = (Index("ix_validationrun_validation", "validation_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    validation_id: Mapped[int] = mapped_column(ForeignKey("validations.id"),
                                               nullable=False)
    request_hash: Mapped[str] = mapped_column(String, default="")
    response_hash: Mapped[str] = mapped_column(String, default="")
    result: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class FindingLink(Base):
    __tablename__ = "finding_links"
    __table_args__ = (Index("ix_findinglink_candidate", "candidate_id"),
                      Index("ix_findinglink_finding", "finding_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    candidate_id: Mapped[int] = mapped_column(ForeignKey("vuln_candidates.id"),
                                              nullable=False)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"),
                                            nullable=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class TechSignature(Base):
    __tablename__ = "tech_signatures"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, unique=True, nullable=False)
    category: Mapped[str] = mapped_column(String, default="other")
    pattern: Mapped[str] = mapped_column(String)
    version_pattern: Mapped[str] = mapped_column(String, default="")
    risk: Mapped[int] = mapped_column(Integer, default=0)
    custom: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AttackPath(Base):
    __tablename__ = "attack_paths"
    __table_args__ = (
        Index("ix_attackpath_program", "program_id"),
        Index("ix_attackpath_score", "program_id", "score"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AttackPathNode(Base):
    __tablename__ = "attack_path_nodes"
    __table_args__ = (Index("ix_attackpathnode_path", "path_id"),
                      Index("ix_attackpathnode_type", "node_type"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("attack_paths.id"),
                                         nullable=False)
    node_type: Mapped[str] = mapped_column(String, nullable=False)  # asset, finding, tech, credential, crown_jewel
    asset_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    finding_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    label: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, default="info")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    order: Mapped[int] = mapped_column(Integer, default=0)


class AttackPathEdge(Base):
    __tablename__ = "attack_path_edges"
    __table_args__ = (Index("ix_attackpathedge_path", "path_id"),
                      Index("ix_attackpathedge_src", "src_node_id"),
                      Index("ix_attackpathedge_dst", "dst_node_id"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    path_id: Mapped[int] = mapped_column(ForeignKey("attack_paths.id"),
                                         nullable=False)
    src_node_id: Mapped[int] = mapped_column(ForeignKey("attack_path_nodes.id"),
                                             nullable=False)
    dst_node_id: Mapped[int] = mapped_column(ForeignKey("attack_path_nodes.id"),
                                             nullable=False)
    relation: Mapped[str] = mapped_column(String, nullable=False)  # chains_into, exploits, accesses, lateral_moves_to
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    order: Mapped[int] = mapped_column(Integer, default=0)


# =====================================================================
# VULNERABILITY RESEARCH LAYER MODELS
# =====================================================================

class EndpointProfile(Base):
    """Understood endpoint: classification, auth/authz expectations,
    understood parameters, sensitive-data and risk assessment."""
    __tablename__ = "endpoint_profiles"
    __table_args__ = (
        UniqueConstraint("program_id", "url", "method",
                         name="uq_endpointprofile_program_url_method"),
        Index("ix_endpointprofile_program", "program_id", "risk"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, default="GET")
    classifications: Mapped[str] = mapped_column(Text, default="[]")
    auth_required: Mapped[str] = mapped_column(String, default="unknown")
    authorization_expected: Mapped[bool] = mapped_column(Boolean, default=False)
    sensitive_data: Mapped[str] = mapped_column(String, default="unknown")
    params: Mapped[str] = mapped_column(Text, default="[]")
    returns_hint: Mapped[str] = mapped_column(String, default="")
    risk: Mapped[str] = mapped_column(String, default="low")
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    rationale: Mapped[str] = mapped_column(Text, default="[]")
    source: Mapped[str] = mapped_column(String, default="crawl")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class SecurityHypothesis(Base):
    """A testable security hypothesis generated from endpoint/profile
    reasoning (not a hardcoded scanner name)."""
    __tablename__ = "security_hypotheses"
    __table_args__ = (
        Index("ix_hypothesis_program_status", "program_id", "status"),
        Index("ix_hypothesis_program_url", "program_id", "url"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    profile_id: Mapped[int | None] = mapped_column(
        ForeignKey("endpoint_profiles.id"), nullable=True)
    url: Mapped[str] = mapped_column(String, default="")
    category: Mapped[str] = mapped_column(String, default="")
    statement: Mapped[str] = mapped_column(Text, default="")
    rationale: Mapped[str] = mapped_column(Text, default="")
    suggested_validation: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[int] = mapped_column(Integer, default=50)
    status: Mapped[str] = mapped_column(String, default="open")
    signals: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class RequestMutation(Base):
    """Record of a controlled request mutation and its observed effect."""
    __tablename__ = "request_mutations"
    __table_args__ = (Index("ix_mutation_program_url", "program_id", "url"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    url: Mapped[str] = mapped_column(String, default="")
    kind: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    request_summary: Mapped[str] = mapped_column(Text, default="{}")
    response_summary: Mapped[str] = mapped_column(Text, default="{}")
    diff_summary: Mapped[str] = mapped_column(Text, default="{}")
    behavior_changed: Mapped[bool] = mapped_column(Boolean, default=False)
    evidence_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ResearchRecommendation(Base):
    """Research-assistant recommendation with its rationale."""
    __tablename__ = "research_recommendations"
    __table_args__ = (
        Index("ix_recommendation_program_status", "program_id", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    subject_kind: Mapped[str] = mapped_column(String, default="endpoint")
    subject_ref: Mapped[str] = mapped_column(String, default="")
    recommendation: Mapped[str] = mapped_column(Text, default="")
    rationale: Mapped[str] = mapped_column(Text, default="")
    priority: Mapped[int] = mapped_column(Integer, default=50)
    status: Mapped[str] = mapped_column(String, default="open")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class LearningRecord(Base):
    """Learning-system outcome: confirmed findings, false positives,
    researcher notes and confidence adjustments per subject."""
    __tablename__ = "learning_records"
    __table_args__ = (Index("ix_learning_program_subject", "program_id", "subject"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    subject: Mapped[str] = mapped_column(String, default="")
    outcome: Mapped[str] = mapped_column(String, default="note")
    delta: Mapped[int] = mapped_column(Integer, default=0)
    detail: Mapped[str] = mapped_column(Text, default="")
    actor: Mapped[str] = mapped_column(String, default="system")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class ReasoningDecision(Base):
    """Adaptive-reasoning decision ledger entry.

    One row per explainable adaptive decision (prioritisation,
    hypothesis transition, validation staging, recommendation closure):
    what was decided, why, which evidence supported it, which
    alternatives were rejected, and the confidence at decision time.
    Append-only; downstream consumers read the latest entry per subject.
    """
    __tablename__ = "reasoning_decisions"
    __table_args__ = (
        Index("ix_reasoning_program_kind", "program_id", "kind"),
        Index("ix_reasoning_program_subject", "program_id",
              "subject_kind", "subject_ref"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String, default="")
    subject_kind: Mapped[str] = mapped_column(String, default="")
    subject_ref: Mapped[str] = mapped_column(String, default="")
    decision: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=0)
    rationale: Mapped[str] = mapped_column(Text, default="")
    evidence_refs: Mapped[str] = mapped_column(Text, default="[]")
    alternatives: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)


# =====================================================================
# INTELLIGENCE LAYER MODELS
# =====================================================================

class Application(Base):
    """Top-level application entity representing a complete application."""
    __tablename__ = "intel_applications"
    __table_args__ = (Index("ix_intelapp_program", "program_id"),
                      UniqueConstraint("program_id", "name", name="uq_intelapp_program_name"))
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="")
    root_domain: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="active")  # active, archived, decommissioned
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelAsset(Base):
    """Unified asset model for all discovered intelligence entities."""
    __tablename__ = "intel_assets"
    __table_args__ = (
        Index("ix_intelasset_program", "program_id", "asset_type"),
        Index("ix_intelasset_value", "program_id", "value"),
        Index("ix_intelasset_status", "program_id", "status"),
        Index("ix_intelasset_criticality", "program_id", "criticality"),
        Index("ix_intelasset_source", "program_id", "source_module"),
        Index("ix_intelasset_seen", "program_id", "last_seen"),
        UniqueConstraint("program_id", "asset_type", "value", name="uq_intelasset_program_type_value"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    application_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_applications.id"), nullable=True)
    asset_type: Mapped[str] = mapped_column(String, nullable=False)  # application, domain, subdomain, host, ip, service, page, route, api_endpoint, parameter, form, js_file, certificate, header, cookie, auth_mechanism, user_role, technology, finding, evidence
    value: Mapped[str] = mapped_column(String, nullable=False)
    normalized_value: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    criticality: Mapped[int] = mapped_column(Integer, default=0)
    status: Mapped[str] = mapped_column(String, default="active")  # active, changed, removed, historical
    source_module: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelRelationship(Base):
    """Graph-based relationships between intelligence assets."""
    __tablename__ = "intel_relationships"
    __table_args__ = (
        Index("ix_intelrel_program", "program_id"),
        Index("ix_intelrel_src", "src_asset_id"),
        Index("ix_intelrel_dst", "dst_asset_id"),
        Index("ix_intelrel_type", "relationship_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    src_asset_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=False)
    dst_asset_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=False)
    relationship_type: Mapped[str] = mapped_column(String, nullable=False)  # contains, exposes, discovered_from, requires, influences, references, uses, communicates_with, changed_from, resolves_to, hosted_by, cname, related
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    source_module: Mapped[str] = mapped_column(String, default="")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelRecord(Base):
    """Normalized module output records feeding the intelligence engine."""
    __tablename__ = "intel_records"
    __table_args__ = (
        Index("ix_intelrec_program", "program_id"),
        Index("ix_intelrec_module", "source_module"),
        Index("ix_intelrec_asset", "asset_id"),
        Index("ix_intelrec_type", "record_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    source_module: Mapped[str] = mapped_column(String, nullable=False)
    record_type: Mapped[str] = mapped_column(String, nullable=False)  # discovery, analysis, evidence, finding, hypothesis
    title: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    data: Mapped[str] = mapped_column(Text, default="{}")
    evidence_refs: Mapped[str] = mapped_column(Text, default="[]")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    severity: Mapped[str] = mapped_column(String, default="informational")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelSnapshot(Base):
    """Historical snapshots for scan comparison and change tracking."""
    __tablename__ = "intel_snapshots"
    __table_args__ = (
        Index("ix_intelsnap_program", "program_id"),
        Index("ix_intelsnap_run", "scan_id"),
        Index("ix_intelsnap_created", "program_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    scan_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("scans.id"), nullable=True)
    name: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    relationship_count: Mapped[int] = mapped_column(Integer, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, default=0)
    data_hash: Mapped[str] = mapped_column(String, default="")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IntelChange(Base):
    """Tracked changes between intelligence snapshots."""
    __tablename__ = "intel_changes"
    __table_args__ = (
        Index("ix_intelchange_program", "program_id"),
        Index("ix_intelchange_snapshot", "snapshot_id"),
        Index("ix_intelchange_asset", "asset_id"),
        Index("ix_intelchange_type", "program_id", "change_type"),
        Index("ix_intelchange_severity", "program_id", "severity"),
        Index("ix_intelchange_created", "program_id", "created_at"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    snapshot_id: Mapped[int] = mapped_column(Integer, ForeignKey("intel_snapshots.id"), nullable=False)
    previous_snapshot_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_snapshots.id"), nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    change_type: Mapped[str] = mapped_column(String, nullable=False)  # new_asset, removed_asset, changed_asset, new_relationship, removed_relationship, new_finding, resolved_finding, changed_technology, changed_endpoint, changed_auth
    asset_value: Mapped[str] = mapped_column(String, default="")
    old_value: Mapped[str] = mapped_column(Text, default="")
    new_value: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String, default="informational")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class FindingCorrelation(Base):
    """Finding deduplication, grouping, and correlation."""
    __table_args__ = (
        Index("ix_findcorr_program", "program_id"),
        Index("ix_findcorr_finding", "finding_id"),
        Index("ix_findcorr_group", "correlation_group"),
        Index("ix_findcorr_validation", "program_id", "validation_state"),
        Index("ix_findcorr_primary", "program_id", "is_primary"),
    )
    __tablename__ = "finding_correlations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    finding_id: Mapped[int] = mapped_column(Integer, ForeignKey("findings.id"), nullable=False)
    correlation_group: Mapped[str] = mapped_column(String, default="")
    deduplication_key: Mapped[str] = mapped_column(String, default="")
    is_primary: Mapped[bool] = mapped_column(Boolean, default=False)
    related_finding_ids: Mapped[str] = mapped_column(Text, default="[]")
    validation_state: Mapped[str] = mapped_column(String, default="pending")  # pending, confirmed, false_positive, duplicate
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class EvidenceRecord(Base):
    """Evidence management linked to assets, findings, and reasoning."""
    __tablename__ = "evidence_records"
    __table_args__ = (
        Index("ix_evidrec_program", "program_id"),
        Index("ix_evidrec_asset", "asset_id"),
        Index("ix_evidrec_finding", "finding_id"),
        Index("ix_evidrec_reasoning", "reasoning_id"),
        Index("ix_evidrec_type", "evidence_type"),
        Index("ix_evidrec_hash", "content_hash"),
        Index("ix_evidrec_source", "program_id", "source_module"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    finding_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("findings.id"), nullable=True)
    reasoning_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("reasoning_records.id"), nullable=True)
    evidence_type: Mapped[str] = mapped_column(String, nullable=False)  # http_response, header, metadata, screenshot, source_reference, discovery_timestamp, module_output
    title: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    content: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str] = mapped_column(String, default="")
    source_module: Mapped[str] = mapped_column(String, default="")
    source_url: Mapped[str] = mapped_column(String, default="")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class ReasoningRecord(Base):
    """AI reasoning, hypotheses, prioritization, and context building."""
    __tablename__ = "reasoning_records"
    __table_args__ = (
        Index("ix_reason_program", "program_id"),
        Index("ix_reason_type", "reasoning_type"),
        Index("ix_reason_asset", "asset_id"),
        Index("ix_reason_priority", "program_id", "priority_score"),
        Index("ix_reason_type_program", "program_id", "reasoning_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    reasoning_type: Mapped[str] = mapped_column(String, nullable=False)  # hypothesis, prioritization, context_summary, pattern_identification, investigation_priority, application_understanding
    title: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    reasoning: Mapped[str] = mapped_column(Text, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    priority_score: Mapped[int] = mapped_column(Integer, default=0)
    supporting_evidence_ids: Mapped[str] = mapped_column(Text, default="[]")
    related_asset_ids: Mapped[str] = mapped_column(Text, default="[]")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class EntityResolution(Base):
    """Normalized entity resolution for URLs, domains, paths, parameters, technologies."""
    __tablename__ = "entity_resolutions"
    __table_args__ = (
        Index("ix_entity_program", "program_id"),
        Index("ix_entity_type", "entity_type"),
        Index("ix_entity_value", "normalized_value"),
        Index("ix_entity_canonical", "canonical_asset_id"),
        UniqueConstraint("program_id", "entity_type", "normalized_value", name="uq_entity_program_type_value"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    entity_type: Mapped[str] = mapped_column(String, nullable=False)  # url, domain, path, parameter, technology, ip, header, cookie
    original_value: Mapped[str] = mapped_column(String, nullable=False)
    normalized_value: Mapped[str] = mapped_column(String, nullable=False)
    canonical_asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    aliases: Mapped[str] = mapped_column(Text, default="[]")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelResearchNote(Base):
    """Human researcher workflow support: notes, investigation history, custom tagging."""
    __tablename__ = "intel_research_notes"
    __table_args__ = (
        Index("ix_resnote_program", "program_id"),
        Index("ix_resnote_asset", "asset_id"),
        Index("ix_resnote_finding", "finding_id"),
        Index("ix_resnote_user", "user_id"),
        Index("ix_resnote_status", "program_id", "status"),
        Index("ix_resnote_priority", "program_id", "priority"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    user_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("users.id"), nullable=True)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    finding_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("findings.id"), nullable=True)
    reasoning_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("reasoning_records.id"), nullable=True)
    note_type: Mapped[str] = mapped_column(String, default="observation")  # observation, hypothesis, investigation, tagging, status_update
    title: Mapped[str] = mapped_column(String, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    tags: Mapped[str] = mapped_column(Text, default="[]")
    evidence_ids: Mapped[str] = mapped_column(Text, default="[]")
    reasoning_ids: Mapped[str] = mapped_column(Text, default="[]")
    status: Mapped[str] = mapped_column(String, default="open")  # open, in_progress, resolved, archived
    priority: Mapped[str] = mapped_column(String, default="medium")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class IntelEvent(Base):
    """Intelligence event system for correlation engine and workflow triggers."""
    __tablename__ = "intel_events"
    __table_args__ = (
        Index("ix_intelev_program", "program_id"),
        Index("ix_intelev_type", "event_type"),
        Index("ix_intelev_asset", "asset_id"),
        Index("ix_intelev_timestamp", "created_at"),
        Index("ix_intelev_processed", "program_id", "processed"),
        Index("ix_intelev_type_program", "program_id", "event_type"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String, nullable=False)  # new_asset_discovered, asset_changed, technology_changed, new_endpoint, new_auth_boundary, new_relationship, finding_created, snapshot_completed, module_completed
    title: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    source_module: Mapped[str] = mapped_column(String, default="")
    related_asset_ids: Mapped[str] = mapped_column(Text, default="[]")
    evidence: Mapped[str] = mapped_column(Text, default="{}")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    possible_impact: Mapped[str] = mapped_column(String, default="")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    processed: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class IntelPipeline(Base):
    """Unified intelligence pipeline state for pause/resume/partial execution."""
    __tablename__ = "intel_pipelines"
    __table_args__ = (
        Index("ix_intelpipe_program", "program_id"),
        Index("ix_intelpipe_status", "program_id", "status"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="pending")  # pending, running, paused, completed, failed
    current_stage: Mapped[str] = mapped_column(String, default="")  # discovery, understanding, context, reasoning
    completed_stages: Mapped[str] = mapped_column(Text, default="[]")
    pending_stages: Mapped[str] = mapped_column(Text, default="[]")
    stage_data: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str] = mapped_column(Text, default="")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


class ScanAuthProfile(Base):
    """Authentication profile for authenticated scanning."""
    __tablename__ = "scan_auth_profiles"
    __table_args__ = (Index("ix_scan_auth_profile_program", "program_id"), {"extend_existing": True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    auth_type: Mapped[str] = mapped_column(String, default="form")  # form, header, bearer, cookie, oauth, mfa
    login_url: Mapped[str] = mapped_column(String, default="")
    username: Mapped[str] = mapped_column(String, default="")
    password: Mapped[str] = mapped_column(String, default="")  # encrypted at rest
    headers: Mapped[str] = mapped_column(Text, default="{}")  # additional headers
    cookies: Mapped[str] = mapped_column(Text, default="{}")  # initial cookies
    token_selector: Mapped[str] = mapped_column(String, default="")  # CSS/JSONPath to extract token
    refresh_url: Mapped[str] = mapped_column(String, default="")
    refresh_method: Mapped[str] = mapped_column(String, default="POST")
    refresh_body: Mapped[str] = mapped_column(Text, default="{}")
    mfa_config: Mapped[str] = mapped_column(Text, default="{}")  # TOTP secret, backup codes
    session_ttl: Mapped[int] = mapped_column(Integer, default=3600)  # seconds
    auto_refresh: Mapped[bool] = mapped_column(default=True)
    verify_url: Mapped[str] = mapped_column(String, default="")  # URL to verify session validity
    verify_selector: Mapped[str] = mapped_column(String, default="")  # selector to check logged-in state
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class SessionState(Base):
    """Persisted session state for auth profiles."""
    __tablename__ = "session_states"
    __table_args__ = (Index("ix_session_profile", "profile_id"), {"extend_existing": True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(Integer, ForeignKey("scan_auth_profiles.id"), nullable=False)
    cookies: Mapped[str] = mapped_column(Text, default="{}")
    headers: Mapped[str] = mapped_column(Text, default="{}")
    tokens: Mapped[str] = mapped_column(Text, default="{}")
    expires_at: Mapped[str | None] = mapped_column(String, nullable=True)
    last_used: Mapped[str] = mapped_column(String, default=_now)
    is_valid: Mapped[bool] = mapped_column(default=True)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class BaselineCapture(Base):
    """Baseline endpoint behavior for differential analysis."""
    __tablename__ = "baseline_captures"
    __table_args__ = (
        Index("ix_baseline_program", "program_id"),
        Index("ix_baseline_asset", "asset_id"),
        Index("ix_baseline_url", "program_id", "url"),
        Index("ix_baseline_auth_role", "program_id", "auth_role"),
        Index("ix_baseline_captured", "program_id", "captured_at"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    asset_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("intel_assets.id"), nullable=True)
    url: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, default="GET")
    params: Mapped[str] = mapped_column(Text, default="{}")
    headers: Mapped[str] = mapped_column(Text, default="{}")
    status_code: Mapped[int] = mapped_column(Integer)
    response_headers: Mapped[str] = mapped_column(Text, default="{}")
    body_hash: Mapped[str] = mapped_column(String, nullable=False)  # SHA256
    body_length: Mapped[int] = mapped_column(Integer)
    response_time_ms: Mapped[int] = mapped_column(Integer)
    auth_profile_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("scan_auth_profiles.id"), nullable=True)
    auth_role: Mapped[str] = mapped_column(String, default="anon")  # anon, user, admin, custom
    captured_at: Mapped[str] = mapped_column(String, default=_now)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class OOBServer(Base):
    """Out-of-band callback server for blind vulnerability detection."""
    __tablename__ = "oob_servers"
    __table_args__ = (Index("ix_oob_program", "program_id"), {"extend_existing": True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    domain: Mapped[str] = mapped_column(String, nullable=False)  # unique subdomain
    dns_port: Mapped[int] = mapped_column(Integer, default=53)
    http_port: Mapped[int] = mapped_column(Integer, default=80)
    https_port: Mapped[int] = mapped_column(Integer, default=443)
    status: Mapped[str] = mapped_column(String, default="stopped")  # stopped, starting, running, error
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    callbacks_received: Mapped[int] = mapped_column(Integer, default=0)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    stopped_at: Mapped[str | None] = mapped_column(String, nullable=True)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class OOBCallback(Base):
    """Received out-of-band callback."""
    __tablename__ = "oob_callbacks"
    __table_args__ = (
        Index("ix_oob_callback_server", "server_id"),
        Index("ix_oob_callback_time", "received_at"),
        Index("ix_oob_callback_subdomain", "subdomain"),
        Index("ix_oob_callback_protocol", "protocol"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    server_id: Mapped[int] = mapped_column(Integer, ForeignKey("oob_servers.id"), nullable=False)
    protocol: Mapped[str] = mapped_column(String, nullable=False)  # dns, http, https
    subdomain: Mapped[str] = mapped_column(String, nullable=False)  # unique per injection
    source_ip: Mapped[str] = mapped_column(String, default="")
    headers: Mapped[str] = mapped_column(Text, default="{}")
    body: Mapped[str] = mapped_column(Text, default="")
    query_params: Mapped[str] = mapped_column(Text, default="{}")
    received_at: Mapped[str] = mapped_column(String, default=_now)
    matched_injection_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class EvasionProfile(Base):
    """WAF evasion profile with mutation rules."""
    __tablename__ = "evasion_profiles"
    __table_args__ = (Index("ix_evasion_name", "name"), {"extend_existing": True})
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String, nullable=False, unique=True)  # cloudflare, modsecurity, akamai, imperva, aws
    description: Mapped[str] = mapped_column(Text, default="")
    rules: Mapped[str] = mapped_column(Text, default="[]")  # JSON array of mutation rules
    payload_types: Mapped[str] = mapped_column(Text, default="[]")  # sqli, xss, ssrf, rce, etc.
    priority: Mapped[int] = mapped_column(Integer, default=0)
    is_builtin: Mapped[bool] = mapped_column(default=False)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class VulnChain(Base):
    """Vulnerability exploit chain."""
    __tablename__ = "vuln_chains"
    __table_args__ = (
        Index("ix_vulnchain_program", "program_id"),
        Index("ix_vulnchain_status", "program_id", "status"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    finding_ids: Mapped[str] = mapped_column(Text, default="[]")  # ordered finding IDs in chain
    preconditions: Mapped[str] = mapped_column(Text, default="[]")  # required state before chain
    postconditions: Mapped[str] = mapped_column(Text, default="[]")  # state after successful chain
    cvss_aggregate: Mapped[str] = mapped_column(Text, default="{}")  # combined CVSS
    blast_radius: Mapped[str] = mapped_column(Text, default="{}")  # affected assets
    status: Mapped[str] = mapped_column(String, default="discovered")  # discovered, validated, exploited, false_positive
    validated_at: Mapped[str | None] = mapped_column(String, nullable=True)
    evidence_ids: Mapped[str] = mapped_column(Text, default="[]")  # supporting evidence
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class VulnChainStep(Base):
    """Individual step in a vulnerability chain."""
    __tablename__ = "vuln_chain_steps"
    __table_args__ = (
        Index("ix_vulnchainstep_chain", "chain_id"),
        Index("ix_vulnchainstep_finding", "finding_id"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    chain_id: Mapped[int] = mapped_column(Integer, ForeignKey("vuln_chains.id"), nullable=False)
    finding_id: Mapped[int] = mapped_column(Integer, ForeignKey("findings.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, default="")
    description: Mapped[str] = mapped_column(Text, default="")
    preconditions: Mapped[str] = mapped_column(Text, default="[]")
    postconditions: Mapped[str] = mapped_column(Text, default="[]")
    cvss_vector: Mapped[str] = mapped_column(String, default="")
    cvss_score: Mapped[float] = mapped_column(default=0.0)
    evidence_ids: Mapped[str] = mapped_column(Text, default="[]")
    order: Mapped[int] = mapped_column(Integer, default=0)


class ScanSchedule(Base):
    """Scheduled scan configuration for continuous monitoring."""
    __tablename__ = "scan_schedules"
    __table_args__ = (
        Index("ix_scanschedule_program", "program_id"),
        Index("ix_scanschedule_active", "program_id", "is_active"),
        Index("ix_scanschedule_next_run", "next_run"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    name: Mapped[str] = mapped_column(String, nullable=False)
    cron_expression: Mapped[str] = mapped_column(String, nullable=False)  # standard cron
    modules: Mapped[str] = mapped_column(Text, default="[]")  # which modules to run
    diff_only: Mapped[bool] = mapped_column(default=True)  # only report changes
    webhook_url: Mapped[str] = mapped_column(String, default="")
    notification_channels: Mapped[str] = mapped_column(Text, default="[]")  # email, slack, teams, webhook
    severity_threshold: Mapped[str] = mapped_column(String, default="medium")  # min severity to notify
    is_active: Mapped[bool] = mapped_column(default=True)
    last_run: Mapped[str | None] = mapped_column(String, nullable=True)
    next_run: Mapped[str | None] = mapped_column(String, nullable=True)
    run_count: Mapped[int] = mapped_column(Integer, default=0)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class NotificationRecord(Base):
    """Sent notifications for findings."""
    __tablename__ = "notification_records"
    __table_args__ = (
        Index("ix_notif_program", "program_id"),
        Index("ix_notif_finding", "finding_id"),
        Index("ix_notif_channel", "channel"),
        Index("ix_notif_status", "status"),
        Index("ix_notif_sent", "sent_at"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    finding_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("findings.id"), nullable=True)
    channel: Mapped[str] = mapped_column(String, nullable=False)  # email, slack, teams, webhook
    recipient: Mapped[str] = mapped_column(String, default="")
    subject: Mapped[str] = mapped_column(String, default="")
    body: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String, default="pending")  # pending, sent, failed
    error: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[str | None] = mapped_column(String, nullable=True)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


SCHEMA_VERSION = "39"


class Database:
    """Production facade over SQLAlchemy with a stable public API.

    Supports SQLite (default) and PostgreSQL (``postgresql://`` URLs) with
    connection pooling for server databases.
    """

    def __init__(self, path: str | Path = "scanner.db", echo: bool = False):
        self.path = str(path)
        is_server = self.path.startswith(("postgresql", "postgres://", "mysql"))
        if not is_server:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        url = self.path if "://" in self.path else f"sqlite:///{self.path}"
        kwargs: dict = {"echo": echo, "future": True}
        if is_server:
            # Connection pooling for production database servers.
            kwargs.update(pool_size=10, max_overflow=20, pool_pre_ping=True,
                          pool_recycle=1800)
        elif ":memory:" not in url:
            # File-based SQLite: close each connection on return so the file is
            # not held open (Windows cannot delete/replace a locked DB file).
            from sqlalchemy.pool import NullPool
            kwargs["poolclass"] = NullPool
        self.engine: Engine = create_engine(url, **kwargs)
        Base.metadata.create_all(self.engine)
        self._ensure_program_columns()
        self.session_factory = sessionmaker(bind=self.engine, expire_on_commit=False)
        self._set_schema_version(SCHEMA_VERSION)

    def _ensure_program_columns(self) -> None:
        """Add additive program-scope columns to existing databases."""
        from sqlalchemy import inspect
        inspector = inspect(self.engine)
        existing = set(inspector.get_table_names())
        additions = [
            ("programs", "scope_version", "INTEGER DEFAULT 1"),
            ("scans", "program_id", "INTEGER"),
            ("findings", "program_id", "INTEGER"),
            ("findings", "asset_id", "INTEGER"),
            ("findings", "title", "TEXT DEFAULT ''"),
            ("findings", "class", "TEXT DEFAULT ''"),
            ("findings", "cvss", "TEXT DEFAULT '{}'"),
            ("findings", "cwe", "TEXT DEFAULT ''"),
            ("findings", "duplicate_of", "INTEGER"),
            ("security_evidence", "program_id", "INTEGER"),
            ("evidence_attachments", "program_id", "INTEGER"),
            ("targets", "tags", "TEXT DEFAULT '[]'"),
            ("asset_relations", "src_id", "INTEGER"),
            ("asset_relations", "dst_id", "INTEGER"),
            ("asset_timeline", "asset_id", "INTEGER"),
            ("asset_history", "asset_id", "INTEGER"),
            ("asset_tags", "asset_id", "INTEGER"),
            ("dns_records", "asset_id", "INTEGER"),
            ("cert_records", "asset_id", "INTEGER"),
            ("cert_records", "pem", "TEXT DEFAULT ''"),
            ("tech_hits", "asset_id", "INTEGER"),
            ("js_files", "url_id", "INTEGER"),
            ("js_files", "source_map_url", "TEXT DEFAULT ''"),
            ("js_files", "source_map_data", "TEXT DEFAULT '{}'"),
            ("js_files", "body_encrypted", "TEXT DEFAULT ''"),
            ("js_files", "parsed_at", "TEXT"),
            ("api_endpoints", "spec_id", "INTEGER"),
            ("api_endpoints", "auth_type", "TEXT DEFAULT 'unknown'"),
            ("api_endpoints", "responses", "TEXT DEFAULT '[]'"),
            ("web_urls", "body", "TEXT DEFAULT ''"),
            ("crawl_urls", "body", "TEXT DEFAULT ''"),
            ("tasks", "heartbeat_at", "TEXT"),
            ("legal_holds", "released_at", "TEXT"),
            ("legal_holds", "released_by", "TEXT"),
        ]
        with self.engine.begin() as conn:
            for table, column, ddl in additions:
                if table not in existing:
                    continue
                cols = {c["name"] for c in inspector.get_columns(table)}
                if column not in cols:
                    conn.exec_driver_sql(
                        f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            if "programs" in existing:
                conn.exec_driver_sql(
                    "UPDATE programs SET scope_version = 1 "
                    "WHERE scope_version IS NULL")
            if "security_evidence" in existing:
                conn.exec_driver_sql(
                    "UPDATE security_evidence SET program_id = ("
                    "SELECT program_id FROM security_check_runs "
                    "WHERE security_check_runs.id = security_evidence.run_id) "
                    "WHERE program_id IS NULL")
            if "evidence_attachments" in existing:
                conn.exec_driver_sql(
                    "UPDATE evidence_attachments SET program_id = ("
                    "SELECT program_id FROM findings "
                    "WHERE findings.id = evidence_attachments.finding_id) "
                    "WHERE program_id IS NULL")
            if "findings" in existing and "scans" in existing:
                conn.exec_driver_sql(
                    "UPDATE findings SET program_id = ("
                    "SELECT program_id FROM scans "
                    "WHERE scans.id = findings.scan_id) "
                    "WHERE program_id IS NULL")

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

    def record_scan(self, domain_id: int, summary: dict, started_at: str,
                    program_id: int | None = None) -> int:
        with self.session() as s:
            scan = Scan(domain_id=domain_id, program_id=program_id,
                        started_at=started_at, finished_at=_now(),
                        total=summary.get("total", 0), confirmed=summary.get("confirmed", 0),
                        manual=summary.get("manual", 0), elapsed=summary.get("elapsed", 0))
            s.add(scan)
            s.commit()
            return scan.id

    def record_finding(self, scan_id: int, f: dict, program_id: int | None = None) -> int:
        # Accept both takeover-shaped payloads (subdomain/matched_service/
        # final_target/status) and security-module payloads (title/class/
        # vuln_class/target/endpoint/severity). Previously the latter lost
        # title/class/target silently (title was stuffed into `service`).
        severity = (f.get("risk") or {}).get("severity") or f.get("severity") or "informational"
        evidence_text = f.get("evidence") or f.get("description") or ""
        if not isinstance(evidence_text, str):
            evidence_text = json.dumps(evidence_text, default=str)
        with self.session() as s:
            finding = Finding(
                scan_id=scan_id, program_id=program_id,
                asset_id=f.get("asset_id"),
                title=str(f.get("title") or f.get("service") or ""),
                vuln_class=str(f.get("class") or f.get("vuln_class") or f.get("category") or ""),
                cvss=json.dumps(f.get("cvss") or {}, default=str)[:4000],
                cwe=str(f.get("cwe") or ""),
                duplicate_of=f.get("duplicate_of"),
                subdomain=(f.get("subdomain") or f.get("asset") or f.get("host")
                           or f.get("target") or ""),
                service=(f.get("matched_service") or f.get("service")
                         or f.get("class") or f.get("vuln_class")),
                target=(f.get("final_target") or f.get("target")
                        or f.get("endpoint") or f.get("url")),
                status=f.get("status") or "vulnerable",
                severity=severity,
                confidence=f.get("confidence"), http_status=f.get("http_status"),
                evidence=evidence_text[:4000])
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
            u = User(username=username, email=email, role=role,
                     api_key=hashlib.sha256(api_key.encode()).hexdigest(),
                     password_hash=password_hash, created_at=_now())
            s.add(u)
            s.commit()
            return u.id

    def user_by_key(self, api_key: str):
        digest = hashlib.sha256(api_key.encode()).hexdigest()
        with self.session() as s:
            row = s.execute(select(User).where(
                User.api_key == digest)).scalar_one_or_none()
            if row is None:
                row = s.execute(select(User).where(
                    User.api_key == api_key)).scalar_one_or_none()
                if row is not None and row.api_key == api_key:
                    row.api_key = digest
                    s.commit()
            return row

    def migrate_plaintext_keys(self) -> int:
        """Hash any legacy plaintext ``User.api_key`` values. Returns count."""
        with self.session() as s:
            rows = s.execute(select(User)).scalars().all()
            migrated = 0
            for u in rows:
                k = u.api_key
                if not k:
                    continue
                is_digest = len(k) == 64 and all(
                    c in "0123456789abcdef" for c in k.lower())
                if not is_digest:
                    u.api_key = hashlib.sha256(k.encode()).hexdigest()
                    migrated += 1
            s.commit()
            return migrated

    def reset_api_key(self, username: str, new_key: str) -> bool:
        """Set a user's API key to the hash of ``new_key``. True if updated."""
        with self.session() as s:
            u = s.execute(select(User).where(
                User.username == username)).scalar_one_or_none()
            if not u:
                return False
            u.api_key = hashlib.sha256(new_key.encode()).hexdigest()
            s.commit()
            return True

    def get_meta(self, key: str, default: str = "") -> str:
        with self.session() as s:
            row = s.get(Meta, key)
            return row.value if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.session() as s:
            row = s.get(Meta, key)
            if row:
                row.value = value
            else:
                s.add(Meta(key=key, value=value))
            s.commit()

    def workflow_set(self, program_id: int, root: str, module: str,
                     status: str, result: dict | None = None) -> None:
        key = f"workflow:{program_id}:{root}:{module}"
        self.set_meta(key, json.dumps({"status": status,
                                       "result": result or {},
                                       "updated_at": _now()}, default=str))

    def workflow_get(self, program_id: int, root: str, module: str) -> dict | None:
        raw = self.get_meta(f"workflow:{program_id}:{root}:{module}")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except Exception:
            return None

    def workflow_list(self, program_id: int, root: str) -> list[dict]:
        prefix = f"workflow:{program_id}:{root}:"
        out = []
        with self.session() as s:
            rows = s.execute(select(Meta).where(
                Meta.key.like(prefix + "%"))).scalars().all()
            for r in rows:
                try:
                    item = json.loads(r.value)
                except Exception:
                    continue
                item["module"] = r.key[len(prefix):]
                out.append(item)
        return sorted(out, key=lambda x: x["module"])

    def workflow_states(self) -> list[dict]:
        out = []
        with self.session() as s:
            rows = s.execute(select(Meta).where(
                Meta.key.like("workflow:%"))).scalars().all()
            for r in rows:
                try:
                    item = json.loads(r.value)
                except Exception:
                    continue
                parts = r.key.split(":")
                if len(parts) >= 4:
                    item.update({"program_id": parts[1], "root": parts[2],
                                 "module": parts[3]})
                    out.append(item)
        return out

    # ---- Hunt Session methods ----

    def create_hunt_session(self, program_id: int, root_domain: str,
                            name: str = "", config: dict | None = None) -> int:
        """Create a new guided hunt session."""
        with self.session() as s:
            session = HuntSession(
                program_id=program_id,
                root_domain=root_domain,
                name=name,
                status="active",
                current_phase="recon",
                completed_phases="[]",
                phase_data="{}",
                config=json.dumps(config or {}),
                created_at=_now(),
                updated_at=_now()
            )
            s.add(session)
            s.commit()
            
            # Create default phases
            phases = [
                ("recon", 0, "Collect DNS, certificates, assets, infrastructure and technology.",
                 "enumerator hunt recon --session <id>"),
                ("map", 1, "Build an application map from recon assets (crawl, API, access).",
                 "enumerator hunt map --session <id>"),
                ("intel", 2, "Correlate assets and rank risk with intelligence engine.",
                 "enumerator hunt intel --session <id>"),
                ("test", 3, "Run security checks and vulnerability detection.",
                 "enumerator hunt test --session <id>"),
                ("validate", 4, "Aggregate validation state for stored candidates.",
                 "enumerator hunt validate --session <id>"),
                ("report", 5, "Render reports from the database.",
                 "enumerator hunt report --session <id>"),
            ]
            for phase_name, order, desc, hint in phases:
                phase = HuntPhase(
                    session_id=session.id,
                    name=phase_name,
                    status="pending",
                    description=desc,
                    command_hint=hint,
                    order=order,
                    created_at=_now()
                )
                s.add(phase)
            s.commit()
            return session.id

    def get_hunt_session(self, session_id: int) -> dict | None:
        """Get hunt session by ID."""
        with self.session() as s:
            session = s.get(HuntSession, session_id)
            if not session:
                return None
            return {
                "id": session.id,
                "program_id": session.program_id,
                "name": session.name,
                "root_domain": session.root_domain,
                "status": session.status,
                "current_phase": session.current_phase,
                "completed_phases": json.loads(session.completed_phases or "[]"),
                "phase_data": json.loads(session.phase_data or "{}"),
                "config": json.loads(session.config or "{}"),
                "notes": session.notes,
                "created_at": session.created_at,
                "updated_at": session.updated_at,
                "finished_at": session.finished_at,
            }

    def list_hunt_sessions(self, program_id: int | None = None,
                           status: str | None = None) -> list[dict]:
        """List hunt sessions."""
        with self.session() as s:
            stmt = select(HuntSession)
            if program_id is not None:
                stmt = stmt.where(HuntSession.program_id == program_id)
            if status:
                stmt = stmt.where(HuntSession.status == status)
            rows = s.execute(stmt.order_by(HuntSession.id.desc())).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "root_domain": r.root_domain, "status": r.status,
                     "current_phase": r.current_phase,
                     "completed_phases": json.loads(r.completed_phases or "[]"),
                     "created_at": r.created_at, "updated_at": r.updated_at}
                    for r in rows]

    def update_hunt_session(self, session_id: int, **kwargs) -> bool:
        """Update hunt session fields."""
        with self.session() as s:
            session = s.get(HuntSession, session_id)
            if not session:
                return False
            for key, value in kwargs.items():
                if hasattr(session, key):
                    if key in ("completed_phases", "phase_data", "config"):
                        value = json.dumps(value, default=str)
                    setattr(session, key, value)
            session.updated_at = _now()
            s.commit()
            return True

    def get_hunt_phases(self, session_id: int) -> list[dict]:
        """Get all phases for a hunt session."""
        with self.session() as s:
            rows = s.execute(select(HuntPhase).where(
                HuntPhase.session_id == session_id).order_by(
                HuntPhase.order)).scalars().all()
            return [{"id": r.id, "session_id": r.session_id, "name": r.name,
                     "status": r.status, "started_at": r.started_at,
                     "finished_at": r.finished_at, "result": json.loads(r.result or "{}"),
                     "error": r.error, "command_hint": r.command_hint,
                     "description": r.description, "order": r.order}
                    for r in rows]

    def start_hunt_phase(self, session_id: int, phase_name: str) -> bool:
        """Mark a phase as running."""
        with self.session() as s:
            phase = s.execute(select(HuntPhase).where(
                HuntPhase.session_id == session_id,
                HuntPhase.name == phase_name)).scalar_one_or_none()
            if not phase:
                return False
            phase.status = "running"
            phase.started_at = _now()
            s.commit()
            
            # Update session current phase
            session = s.get(HuntSession, session_id)
            if session:
                session.current_phase = phase_name
                session.updated_at = _now()
                s.commit()
            return True

    def complete_hunt_phase(self, session_id: int, phase_name: str,
                            result: dict | None = None) -> bool:
        """Mark a phase as completed."""
        with self.session() as s:
            phase = s.execute(select(HuntPhase).where(
                HuntPhase.session_id == session_id,
                HuntPhase.name == phase_name)).scalar_one_or_none()
            if not phase:
                return False
            phase.status = "completed"
            phase.finished_at = _now()
            phase.result = json.dumps(result or {}, default=str)
            s.commit()
            
            # Update session
            session = s.get(HuntSession, session_id)
            if session:
                completed = json.loads(session.completed_phases or "[]")
                if phase_name not in completed:
                    completed.append(phase_name)
                session.completed_phases = json.dumps(completed)
                
                # Move to next phase
                phases = ["recon", "map", "intel", "test", "validate", "report"]
                try:
                    idx = phases.index(phase_name)
                    if idx + 1 < len(phases):
                        session.current_phase = phases[idx + 1]
                except ValueError:
                    pass
                
                session.updated_at = _now()
                s.commit()
            return True

    def fail_hunt_phase(self, session_id: int, phase_name: str, error: str) -> bool:
        """Mark a phase as failed."""
        with self.session() as s:
            phase = s.execute(select(HuntPhase).where(
                HuntPhase.session_id == session_id,
                HuntPhase.name == phase_name)).scalar_one_or_none()
            if not phase:
                return False
            phase.status = "failed"
            phase.finished_at = _now()
            phase.error = error[:4000]
            s.commit()
            return True

    def skip_hunt_phase(self, session_id: int, phase_name: str) -> bool:
        """Mark a phase as skipped."""
        with self.session() as s:
            phase = s.execute(select(HuntPhase).where(
                HuntPhase.session_id == session_id,
                HuntPhase.name == phase_name)).scalar_one_or_none()
            if not phase:
                return False
            phase.status = "skipped"
            phase.finished_at = _now()
            s.commit()
            
            # Update session
            session = s.get(HuntSession, session_id)
            if session:
                completed = json.loads(session.completed_phases or "[]")
                if phase_name not in completed:
                    completed.append(phase_name)
                session.completed_phases = json.dumps(completed)
                session.updated_at = _now()
                s.commit()
            return True

    def register_security_check(self, name: str, description: str = "",
                                version: str = "1.0",
                                dependencies: list[str] | None = None,
                                required_input: list[str] | None = None,
                                risk_category: str = "",
                                asset_types: list[str] | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(SecurityCheck).where(
                SecurityCheck.name == name)).scalar_one_or_none()
            if row:
                row.description = description
                row.version = version
                row.dependencies = json.dumps(dependencies or [])
                row.required_input = json.dumps(required_input or [])
                row.risk_category = risk_category
                row.asset_types = json.dumps(asset_types or [])
                s.commit()
                return row.id
            row = SecurityCheck(name=name, description=description,
                                version=version,
                                dependencies=json.dumps(dependencies or []),
                                required_input=json.dumps(required_input or []),
                                risk_category=risk_category,
                                asset_types=json.dumps(asset_types or []))
            s.add(row)
            s.commit()
            return row.id

    def list_security_checks(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(SecurityCheck).order_by(
                SecurityCheck.name)).scalars().all()
            return [{"id": r.id, "name": r.name, "description": r.description,
                     "version": r.version,
                     "dependencies": json.loads(r.dependencies or "[]"),
                     "required_input": json.loads(r.required_input or "[]"),
                     "risk_category": r.risk_category,
                     "asset_types": json.loads(r.asset_types or "[]"),
                     "enabled": r.enabled} for r in rows]

    def create_security_run(self, check_name: str, program_id: int,
                            root: str = "", asset: str = "") -> int:
        with self.session() as s:
            r = SecurityCheckRun(check_name=check_name, program_id=program_id,
                                 root=root, asset=asset, status="running",
                                 started_at=_now())
            s.add(r)
            s.commit()
            return r.id

    def update_security_run(self, run_id: int, status: str,
                            progress: int | None = None,
                            result: dict | None = None,
                            error: str | None = None) -> None:
        with self.session() as s:
            r = s.get(SecurityCheckRun, run_id)
            if not r:
                return
            r.status = status
            if progress is not None:
                r.progress = progress
            if result is not None:
                r.result = json.dumps(result, default=str)
            if error is not None:
                r.error = error[:4000]
            if status in ("completed", "failed"):
                r.finished_at = _now()
            r.updated_at = _now() if hasattr(r, "updated_at") else r.started_at
            s.commit()

    def add_security_evidence(self, run_id: int, check_name: str, asset: str,
                              url: str, source: str, description: str,
                              raw_data: str = "", parsed_data: dict | None = None,
                              severity: str = "informational",
                              confidence: int = 50,
                              program_id: int | None = None) -> int:
        with self.session() as s:
            if program_id is None:
                run = s.get(SecurityCheckRun, run_id)
                program_id = run.program_id if run else None
            e = SecurityEvidence(run_id=run_id, program_id=program_id,
                                 check_name=check_name,
                                 asset=asset, url=url, source=source,
                                 description=description,
                                 raw_data=raw_data[:20000],
                                 parsed_data=json.dumps(parsed_data or {}, default=str),
                                 severity=severity, confidence=confidence)
            s.add(e)
            s.commit()
            return e.id

    def add_security_finding(self, run_id: int, title: str, asset: str,
                             description: str = "", severity: str = "informational",
                             confidence: int = 50, endpoint: str = "",
                             evidence_id: int | None = None, cwe: str = "",
                             cvss: str = "", remediation: str = "",
                             references: list[str] | None = None,
                             finding_id: int | None = None) -> int:
        with self.session() as s:
            f = SecurityFinding(run_id=run_id, finding_id=finding_id,
                                title=title, description=description,
                                severity=severity, confidence=confidence,
                                asset=asset, endpoint=endpoint,
                                evidence_id=evidence_id, cwe=cwe, cvss=cvss,
                                remediation=remediation,
                                references=json.dumps(references or []))
            s.add(f)
            s.commit()
            return f.id

    def add_security_recommendation(self, check_name: str, asset: str,
                                    title: str, body: str,
                                    priority: str = "medium") -> int:
        with self.session() as s:
            r = SecurityRecommendation(check_name=check_name, asset=asset,
                                       title=title, body=body, priority=priority)
            s.add(r)
            s.commit()
            return r.id

    def add_security_rule(self, check_name: str, rule_id: str, title: str,
                          description: str = "", severity: str = "informational",
                          remediation: str = "", cwe: str = "", cvss: str = "",
                          references: list[str] | None = None) -> int:
        with self.session() as s:
            r = SecurityRule(check_name=check_name, rule_id=rule_id,
                             title=title, description=description,
                             severity=severity, remediation=remediation,
                             cwe=cwe, cvss=cvss,
                             references=json.dumps(references or []))
            s.add(r)
            s.commit()
            return r.id

    def list_security_rules(self, check_name: str | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityRule)
            if check_name:
                stmt = stmt.where(SecurityRule.check_name == check_name)
            rows = s.execute(stmt.order_by(SecurityRule.id)).scalars().all()
            return [{"id": r.id, "check_name": r.check_name, "rule_id": r.rule_id,
                     "title": r.title, "description": r.description,
                     "severity": r.severity, "remediation": r.remediation,
                     "cwe": r.cwe, "cvss": r.cvss,
                     "references": json.loads(r.references or "[]"),
                     "enabled": r.enabled} for r in rows]

    def add_check_result(self, run_id: int, check_name: str, asset: str,
                         status: str, score: int = 0,
                         details: dict | None = None) -> int:
        with self.session() as s:
            r = CheckResult(run_id=run_id, check_name=check_name, asset=asset,
                            status=status, score=score,
                            details=json.dumps(details or {}, default=str))
            s.add(r)
            s.commit()
            return r.id

    def add_evidence_attachment(self, evidence_id: int, kind: str, path: str,
                                digest: str = "") -> int:
        with self.session() as s:
            a = SecurityEvidenceAttachment(evidence_id=evidence_id, kind=kind,
                                           path=path, digest=digest)
            s.add(a)
            s.commit()
            return a.id

    def list_security_runs(self, program_id: int | None = None,
                           root: str | None = None,
                           check_name: str | None = None,
                           limit: int = 100) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityCheckRun)
            if program_id is not None:
                stmt = stmt.where(SecurityCheckRun.program_id == program_id)
            if root:
                stmt = stmt.where(SecurityCheckRun.root == root)
            if check_name:
                stmt = stmt.where(SecurityCheckRun.check_name == check_name)
            rows = s.execute(stmt.order_by(SecurityCheckRun.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "check_name": r.check_name,
                     "program_id": r.program_id, "root": r.root, "asset": r.asset,
                     "status": r.status, "progress": r.progress,
                     "result": json.loads(r.result or "{}"), "error": r.error,
                     "started_at": r.started_at, "finished_at": r.finished_at}
                    for r in rows]

    def list_security_evidence(self, run_id: int | None = None,
                               asset: str | None = None,
                               check_name: str | None = None,
                               limit: int = 200,
                               program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityEvidence)
            if run_id is not None:
                stmt = stmt.where(SecurityEvidence.run_id == run_id)
            if asset:
                stmt = stmt.where(SecurityEvidence.asset == asset)
            if check_name:
                stmt = stmt.where(SecurityEvidence.check_name == check_name)
            if program_id is not None:
                stmt = stmt.where(SecurityEvidence.program_id == program_id)
            rows = s.execute(stmt.order_by(SecurityEvidence.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "run_id": r.run_id,
                     "program_id": r.program_id, "check_name": r.check_name,
                     "asset": r.asset, "url": r.url, "source": r.source,
                     "description": r.description, "raw_data": r.raw_data,
                     "parsed_data": json.loads(r.parsed_data or "{}"),
                     "severity": r.severity, "confidence": r.confidence,
                     "created_at": r.created_at} for r in rows]

    def list_security_findings(self, run_id: int | None = None,
                               asset: str | None = None,
                               limit: int = 200,
                               program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityFinding)
            if run_id is not None:
                stmt = stmt.where(SecurityFinding.run_id == run_id)
            if asset:
                stmt = stmt.where(SecurityFinding.asset == asset)
            if program_id is not None:
                # Scope in SQL: a security finding belongs to a program through
                # its run (scans.program_id) or its linked finding.
                scoped_runs = select(Scan.id).where(Scan.program_id == program_id)
                scoped_findings = select(Finding.id).where(
                    Finding.program_id == program_id)
                stmt = stmt.where(
                    SecurityFinding.run_id.in_(scoped_runs) |
                    SecurityFinding.finding_id.in_(scoped_findings))
            rows = s.execute(stmt.order_by(SecurityFinding.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "run_id": r.run_id, "finding_id": r.finding_id,
                     "title": r.title, "description": r.description,
                     "severity": r.severity, "confidence": r.confidence,
                     "asset": r.asset, "endpoint": r.endpoint,
                     "evidence_id": r.evidence_id, "cwe": r.cwe, "cvss": r.cvss,
                     "remediation": r.remediation,
                     "references": json.loads(r.references or "[]"),
                     "workflow_status": r.workflow_status,
                     "created_at": r.created_at, "updated_at": r.updated_at}
                    for r in rows]

    def list_security_recommendations(self, asset: str | None = None,
                                      limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityRecommendation)
            if asset:
                stmt = stmt.where(SecurityRecommendation.asset == asset)
            rows = s.execute(stmt.order_by(SecurityRecommendation.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "check_name": r.check_name, "asset": r.asset,
                     "title": r.title, "body": r.body, "priority": r.priority,
                     "created_at": r.created_at} for r in rows]

    def search_security_evidence(self, query: str, limit: int = 100) -> list[dict]:
        like = f"%{query.lower()}%"
        with self.session() as s:
            rows = s.execute(select(SecurityEvidence).where(
                func.lower(SecurityEvidence.description).like(like) |
                func.lower(SecurityEvidence.raw_data).like(like) |
                func.lower(SecurityEvidence.asset).like(like)).order_by(
                SecurityEvidence.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "run_id": r.run_id, "check_name": r.check_name,
                     "asset": r.asset, "description": r.description,
                     "severity": r.severity, "created_at": r.created_at}
                    for r in rows]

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

    def create_organization(self, name: str, domain: str = "",
                            notes: str = "") -> int:
        with self.session() as s:
            o = Organization(name=name, domain=domain, notes=notes)
            s.add(o)
            s.commit()
            return o.id

    def list_organizations(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Organization).order_by(Organization.id)).scalars().all()
            return [{"id": o.id, "name": o.name, "domain": o.domain,
                     "notes": o.notes} for o in rows]

    def create_program(self, name: str, platform: str = "private", url: str = "",
                       notes: str = "", actor: str = "system",
                       org_id: int | None = None,
                       creator_user_id: int | None = None) -> int:
        with self.session() as s:
            p = Program(name=name, platform=platform, url=url, notes=notes,
                        org_id=org_id, scope_version=1)
            s.add(p)
            s.flush()
            s.add(ProgramHistory(program_id=p.id, event="program_created",
                                 actor=actor, payload=json.dumps(
                                     {"name": name, "platform": platform})))
            if creator_user_id is not None:
                s.add(ProgramMember(program_id=p.id, user_id=creator_user_id,
                                    role="lead"))
            s.commit()
            return p.id

    def get_program(self, program_id: int) -> dict | None:
        with self.session() as s:
            p = s.get(Program, program_id)
            if not p:
                return None
            return {"id": p.id, "name": p.name, "platform": p.platform,
                    "url": p.url, "status": p.status, "notes": p.notes,
                    "scope_version": p.scope_version, "org_id": p.org_id,
                    "created_at": p.created_at, "updated_at": p.updated_at}

    def list_programs(self, status: str | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Program)
            if status:
                stmt = stmt.where(Program.status == status)
            rows = s.execute(stmt.order_by(Program.id.desc())).scalars().all()
            return [{"id": p.id, "name": p.name, "platform": p.platform,
                     "url": p.url, "status": p.status,
                     "scope_version": p.scope_version, "org_id": p.org_id,
                     "created_at": p.created_at} for p in rows]

    def list_programs_for_user(self, user_id: int, role: str = "viewer",
                               status: str | None = None) -> list[dict]:
        if role == "admin":
            return self.list_programs(status)
        with self.session() as s:
            member_count = s.execute(select(func.count()).select_from(
                ProgramMember)).scalar() or 0
            if member_count == 0:
                return self.list_programs(status)
            stmt = (select(Program).join(
                ProgramMember, ProgramMember.program_id == Program.id)
                .where(ProgramMember.user_id == user_id))
            if status:
                stmt = stmt.where(Program.status == status)
            rows = s.execute(stmt.order_by(Program.id.desc())).scalars().all()
            return [{"id": p.id, "name": p.name, "platform": p.platform,
                     "url": p.url, "status": p.status,
                     "scope_version": p.scope_version, "org_id": p.org_id,
                     "created_at": p.created_at} for p in rows]

    def update_program(self, program_id: int, **fields) -> dict | None:
        allowed = {"name", "platform", "url", "status", "notes", "org_id"}
        with self.session() as s:
            p = s.get(Program, program_id)
            if not p:
                return None
            changed = {}
            for k, v in fields.items():
                if k in allowed and v is not None:
                    if k == "status" and v not in ("active", "paused", "closed"):
                        raise ValueError("status must be active, paused, or closed")
                    setattr(p, k, v)
                    changed[k] = v
            if changed:
                p.updated_at = _now()
                s.add(ProgramHistory(program_id=p.id, event="program_updated",
                                     payload=json.dumps(changed, default=str)))
            s.commit()
            return {"id": p.id, "name": p.name, "status": p.status,
                    "scope_version": p.scope_version}

    def set_program_status(self, program_id: int, status: str,
                           actor: str = "system") -> dict | None:
        if status not in ("active", "paused", "closed"):
            raise ValueError("status must be active, paused, or closed")
        with self.session() as s:
            p = s.get(Program, program_id)
            if not p:
                return None
            p.status = status
            p.updated_at = _now()
            s.add(ProgramHistory(program_id=p.id, event="program_status_changed",
                                 actor=actor,
                                 payload=json.dumps({"status": status})))
            s.commit()
            return {"id": p.id, "status": p.status}

    def ensure_program_active(self, program_id: int) -> dict:
        p = self.get_program(program_id)
        if not p:
            raise ProgramStatusError(f"program {program_id} not found")
        if p["status"] == "closed":
            raise ProgramStatusError(f"program {program_id} is closed")
        return p

    def program_member_role(self, program_id: int, user_id: int) -> str | None:
        with self.session() as s:
            m = s.execute(select(ProgramMember).where(
                ProgramMember.program_id == program_id,
                ProgramMember.user_id == user_id)).scalar_one_or_none()
            return m.role if m else None

    def ensure_program_access(self, program_id: int, user_id: int,
                              permission: str | None = None,
                              global_role: str = "viewer") -> dict:
        p = self.get_program(program_id)
        if not p:
            raise ProgramAccessError(f"program {program_id} not found")
        if global_role == "admin":
            return p
        role = self.program_member_role(program_id, user_id)
        if role is None:
            with self.session() as s:
                member_count = s.execute(select(func.count()).select_from(
                    ProgramMember)).scalar() or 0
            if member_count == 0:
                return p
            raise ProgramAccessError(
                f"user {user_id} is not assigned to program {program_id}")
        if permission in ("scan:run", "program:write"):
            from ..platform.auth import ROLES
            if global_role not in ROLES or not (
                    "*" in ROLES[global_role] or permission in ROLES[global_role]):
                raise PermissionError(
                    f"global role {global_role!r} lacks {permission!r}")
            if role not in ("researcher", "lead"):
                raise PermissionError(
                    f"program role {role!r} cannot perform {permission!r}")
        if permission == "program:invite" and role != "lead":
            raise PermissionError("only a program lead can invite members")
        return p

    def add_scope_rule(self, program_id: int, kind: str, target_type: str,
                       value: str, source: str = "manual",
                       actor: str = "system") -> int:
        with self.session() as s:
            p = s.get(Program, program_id)
            if not p:
                raise ValueError("program not found")
            r = ScopeRule(program_id=program_id, kind=kind,
                          target_type=target_type, value=value, source=source)
            s.add(r)
            s.flush()
            p.scope_version = (p.scope_version or 1) + 1
            p.updated_at = _now()
            s.add(ProgramHistory(program_id=program_id, event="scope_added",
                                 actor=actor,
                                 payload=json.dumps({"kind": kind,
                                                     "type": target_type,
                                                     "value": value,
                                                     "scope_version":
                                                         p.scope_version})))
            s.commit()
            return r.id

    def remove_scope_rule(self, program_id: int, rule_id: int,
                          actor: str = "system") -> bool:
        with self.session() as s:
            p = s.get(Program, program_id)
            r = s.get(ScopeRule, rule_id)
            if not p or not r or r.program_id != program_id:
                return False
            s.delete(r)
            p.scope_version = (p.scope_version or 1) + 1
            p.updated_at = _now()
            s.add(ProgramHistory(program_id=program_id, event="scope_removed",
                                 actor=actor,
                                 payload=json.dumps({"rule_id": rule_id,
                                                     "scope_version":
                                                         p.scope_version})))
            s.commit()
            return True

    def list_scope_rules(self, program_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ScopeRule).where(
                ScopeRule.program_id == program_id).order_by(ScopeRule.id)).scalars().all()
            return [{"id": r.id, "kind": r.kind, "target_type": r.target_type,
                     "value": r.value, "source": r.source,
                     "created_at": r.created_at} for r in rows]

    def add_note(self, program_id: int, body: str, tags: list[str] | None = None,
                 asset_id: int | None = None, actor: str = "system") -> int:
        stored = body
        try:
            from .crypto_store import encrypt_text, load_key
            load_key()
            stored = encrypt_text(body)
        except Exception:
            stored = body
        with self.session() as s:
            n = ResearchNote(program_id=program_id, body=stored,
                             tags=json.dumps(tags or []), asset_id=asset_id)
            s.add(n)
            s.flush()
            s.add(ProgramHistory(program_id=program_id, event="note_added",
                                 actor=actor,
                                 payload=json.dumps({"note_id": n.id})))
            s.commit()
            return n.id

    def list_notes(self, program_id: int, limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ResearchNote).where(
                ResearchNote.program_id == program_id)
                .order_by(ResearchNote.id.desc()).limit(limit)).scalars().all()
            out = []
            for n in rows:
                body = n.body
                try:
                    from .crypto_store import decrypt_text, load_key
                    load_key()
                    body = decrypt_text(n.body)
                except Exception:
                    body = n.body
                out.append({"id": n.id, "body": body,
                            "tags": json.loads(n.tags or "[]"),
                            "asset_id": n.asset_id, "created_at": n.created_at})
            return out

    def add_history(self, program_id: int, event: str, actor: str = "system",
                    payload: dict | None = None) -> int:
        with self.session() as s:
            h = ProgramHistory(program_id=program_id, event=event, actor=actor,
                               payload=json.dumps(payload or {}, default=str))
            s.add(h)
            s.commit()
            return h.id

    def list_history(self, program_id: int, limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ProgramHistory).where(
                ProgramHistory.program_id == program_id)
                .order_by(ProgramHistory.id.desc()).limit(limit)).scalars().all()
            return [{"id": h.id, "event": h.event, "actor": h.actor,
                     "payload": json.loads(h.payload or "{}"),
                     "created_at": h.created_at} for h in rows]

    def add_program_member(self, program_id: int, user_id: int,
                           role: str = "researcher") -> int:
        if role not in ("viewer", "researcher", "lead"):
            raise ValueError("role must be viewer, researcher, or lead")
        with self.session() as s:
            existing = s.execute(select(ProgramMember).where(
                ProgramMember.program_id == program_id,
                ProgramMember.user_id == user_id)).scalar_one_or_none()
            if existing:
                existing.role = role
                s.commit()
                return existing.id
            m = ProgramMember(program_id=program_id, user_id=user_id, role=role)
            s.add(m)
            s.commit()
            return m.id

    def list_program_members(self, program_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ProgramMember).where(
                ProgramMember.program_id == program_id)).scalars().all()
            return [{"id": m.id, "user_id": m.user_id, "role": m.role}
                    for m in rows]

    def export_program(self, program_id: int) -> dict | None:
        p = self.get_program(program_id)
        if not p:
            return None
        return {
            "program": p,
            "scope": self.list_scope_rules(program_id),
            "notes": self.list_notes(program_id),
            "members": self.list_program_members(program_id),
            "history": self.list_history(program_id, limit=1000),
        }

    def delete_program(self, program_id: int, actor: str = "system") -> bool:
        """Delete a program and every row that belongs to it.

        Child rows are removed from every table carrying a ``program_id``
        column (discovered from the live schema, so new tables are covered
        automatically), then the program row itself. Returns False when the
        program does not exist.
        """
        with self.session() as s:
            p = s.get(Program, program_id)
            if not p:
                return False
            tables = [r[0] for r in s.execute(text(
                "select name from sqlite_master where type='table'")).all()]
            for tbl in tables:
                if tbl == Program.__tablename__:
                    continue
                cols = [c[1] for c in s.execute(
                    text(f'pragma table_info("{tbl}")')).all()]
                if "program_id" in cols:
                    s.execute(text(
                        f'delete from "{tbl}" where program_id = :pid'),
                        {"pid": program_id})
            s.delete(p)
            s.commit()
            return True

    def record_intel(self, program_id: int, asset_value: str, kind: str,
                     source: str = "manual", confidence: int = 50,
                     data: dict | None = None) -> int:
        payload = json.dumps(data or {}, sort_keys=True, default=str)
        with self.session() as s:
            existing = s.execute(select(IntelligenceRecord).where(
                IntelligenceRecord.program_id == program_id,
                IntelligenceRecord.asset_value == asset_value,
                IntelligenceRecord.kind == kind,
                IntelligenceRecord.source == source,
                IntelligenceRecord.data == payload
            )).scalar_one_or_none()
            if existing:
                return existing.id
            r = IntelligenceRecord(program_id=program_id, asset_value=asset_value,
                                   kind=kind, source=source, confidence=confidence,
                                   data=payload)
            s.add(r)
            s.commit()
            return r.id

    def list_intel(self, program_id: int, kind: str | None = None,
                   asset_value: str | None = None, limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(IntelligenceRecord).where(IntelligenceRecord.program_id == program_id)
            if kind:
                stmt = stmt.where(IntelligenceRecord.kind == kind)
            if asset_value:
                stmt = stmt.where(IntelligenceRecord.asset_value == asset_value)
            rows = s.execute(stmt.order_by(IntelligenceRecord.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "kind": r.kind,
                     "source": r.source, "confidence": r.confidence,
                     "data": json.loads(r.data or "{}"),
                     "fetched_at": r.fetched_at} for r in rows]

    def list_applications(self, program_id: int, limit: int = 200) -> list[dict]:
        rows = self.list_intel(program_id, kind="application", limit=limit)
        apps = []
        for r in rows:
            data = r.get("data") or {}
            apps.append({
                "asset_value": r["asset_value"],
                "name": data.get("name") or data.get("title") or r["asset_value"],
                "version": data.get("version", ""),
                "category": data.get("category", "application"),
                "source": r["source"],
                "confidence": r["confidence"],
                "fetched_at": r["fetched_at"],
            })
        return apps

    def record_whois(self, program_id: int, domain: str, data: dict,
                     source: str = "rdap", confidence: int = 90) -> int:
        payload = json.dumps(data, sort_keys=True, default=str)
        with self.session() as s:
            r = WhoisRecord(
                program_id=program_id, domain=domain, source=source,
                registrar=data.get("registrar", ""),
                registrant_org=data.get("registrant_org", ""),
                registrant_country=data.get("registrant_country", ""),
                abuse_email=data.get("abuse_email", ""),
                abuse_phone=data.get("abuse_phone", ""),
                nameservers=json.dumps(data.get("nameservers", [])),
                statuses=json.dumps(data.get("statuses", [])),
                events=json.dumps(data.get("events", [])),
                raw_data=payload, confidence=confidence)
            s.add(r)
            s.commit()
            return r.id

    def list_whois(self, program_id: int, domain: str | None = None,
                   limit: int = 100) -> list[dict]:
        with self.session() as s:
            stmt = select(WhoisRecord).where(WhoisRecord.program_id == program_id)
            if domain:
                stmt = stmt.where(WhoisRecord.domain == domain)
            rows = s.execute(stmt.order_by(WhoisRecord.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "domain": r.domain, "source": r.source,
                     "registrar": r.registrar,
                     "registrant_org": r.registrant_org,
                     "registrant_country": r.registrant_country,
                     "abuse_email": r.abuse_email, "abuse_phone": r.abuse_phone,
                     "nameservers": json.loads(r.nameservers or "[]"),
                     "statuses": json.loads(r.statuses or "[]"),
                     "events": json.loads(r.events or "[]"),
                     "raw_data": json.loads(r.raw_data or "{}"),
                     "confidence": r.confidence, "fetched_at": r.fetched_at}
                    for r in rows]

    def latest_whois(self, program_id: int, domain: str) -> dict | None:
        rows = self.list_whois(program_id, domain, limit=1)
        return rows[0] if rows else None

    def record_network_asset(self, program_id: int, asset_value: str,
                             asset_type: str = "host", asn: str = "",
                             org: str = "", cloud: str = "", cdn: str = "",
                             source: str = "network", confidence: int = 50,
                             metadata: dict | None = None) -> int:
        payload = json.dumps(metadata or {}, sort_keys=True, default=str)
        with self.session() as s:
            r = s.execute(select(NetworkAsset).where(
                NetworkAsset.program_id == program_id,
                NetworkAsset.asset_value == asset_value,
                NetworkAsset.asset_type == asset_type)).scalar_one_or_none()
            if r is None:
                r = NetworkAsset(program_id=program_id, asset_value=asset_value,
                                 asset_type=asset_type, asn=asn, org=org,
                                 cloud=cloud, cdn=cdn, source=source,
                                 confidence=confidence,
                                 asset_metadata=payload)
                s.add(r)
            else:
                r.asn = asn or r.asn
                r.org = org or r.org
                r.cloud = cloud or r.cloud
                r.cdn = cdn or r.cdn
                r.source = source
                r.confidence = confidence
                r.asset_metadata = payload
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_port_observation(self, program_id: int, asset_value: str,
                                ip: str, port: int, protocol: str = "tcp",
                                service: str = "", banner: str = "",
                                version: str = "", tls_enabled: bool = False,
                                tls_subject: str = "", tls_issuer: str = "",
                                response_hash: str = "", raw_data: dict | None = None,
                                source: str = "network") -> int:
        payload = json.dumps(raw_data or {}, sort_keys=True, default=str)
        with self.session() as s:
            r = s.execute(select(PortObservation).where(
                PortObservation.program_id == program_id,
                PortObservation.asset_value == asset_value,
                PortObservation.ip == ip,
                PortObservation.port == port,
                PortObservation.protocol == protocol)).scalar_one_or_none()
            if r is None:
                r = PortObservation(program_id=program_id, asset_value=asset_value,
                                    ip=ip, port=port, protocol=protocol,
                                    service=service, banner=banner,
                                    version=version, tls_enabled=tls_enabled,
                                    tls_subject=tls_subject, tls_issuer=tls_issuer,
                                    response_hash=response_hash, raw_data=payload,
                                    source=source)
                s.add(r)
            else:
                r.service = service or r.service
                r.banner = banner or r.banner
                r.version = version or r.version
                r.tls_enabled = tls_enabled
                r.tls_subject = tls_subject or r.tls_subject
                r.tls_issuer = tls_issuer or r.tls_issuer
                r.response_hash = response_hash or r.response_hash
                r.raw_data = payload
                r.source = source
                r.last_seen = _now()
                r.observed_at = r.last_seen
            s.commit()
            return r.id

    def record_service_fingerprint(self, program_id: int, asset_value: str,
                                   port: int, protocol: str = "tcp",
                                   service: str = "", version: str = "",
                                   fingerprint: str = "", source: str = "network",
                                   confidence: int = 50) -> int:
        with self.session() as s:
            r = s.execute(select(ServiceFingerprint).where(
                ServiceFingerprint.program_id == program_id,
                ServiceFingerprint.asset_value == asset_value,
                ServiceFingerprint.port == port,
                ServiceFingerprint.protocol == protocol,
                ServiceFingerprint.service == service)).scalar_one_or_none()
            if r is None:
                r = ServiceFingerprint(program_id=program_id,
                                       asset_value=asset_value, port=port,
                                       protocol=protocol, service=service,
                                       version=version, fingerprint=fingerprint,
                                       source=source, confidence=confidence)
                s.add(r)
            else:
                r.version = version or r.version
                r.fingerprint = fingerprint or r.fingerprint
                r.source = source
                r.confidence = confidence
            s.commit()
            return r.id

    def add_network_timeline(self, program_id: int, asset_value: str, event: str,
                             old_value: str = "", new_value: str = "",
                             source: str = "network") -> int:
        with self.session() as s:
            r = NetworkTimeline(program_id=program_id, asset_value=asset_value,
                                event=event, old_value=old_value,
                                new_value=new_value, source=source)
            s.add(r)
            s.commit()
            return r.id

    def list_network_assets(self, program_id: int,
                            asset_type: str | None = None,
                            limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(NetworkAsset).where(NetworkAsset.program_id == program_id)
            if asset_type:
                stmt = stmt.where(NetworkAsset.asset_type == asset_type)
            rows = s.execute(stmt.order_by(NetworkAsset.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value,
                     "asset_type": r.asset_type, "asn": r.asn, "org": r.org,
                     "cloud": r.cloud, "cdn": r.cdn, "source": r.source,
                     "confidence": r.confidence,
                     "metadata": json.loads(r.asset_metadata or "{}"),
                     "first_seen": r.first_seen, "last_seen": r.last_seen}
                    for r in rows]

    def list_port_observations(self, program_id: int,
                               asset_value: str | None = None,
                               limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(PortObservation).where(
                PortObservation.program_id == program_id)
            if asset_value:
                stmt = stmt.where(PortObservation.asset_value == asset_value)
            rows = s.execute(stmt.order_by(PortObservation.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "ip": r.ip,
                     "port": r.port, "protocol": r.protocol, "service": r.service,
                     "banner": r.banner, "version": r.version,
                     "tls_enabled": r.tls_enabled, "tls_subject": r.tls_subject,
                     "tls_issuer": r.tls_issuer, "response_hash": r.response_hash,
                     "raw_data": json.loads(r.raw_data or "{}"),
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen, "observed_at": r.observed_at}
                    for r in rows]

    def list_service_fingerprints(self, program_id: int,
                                  asset_value: str | None = None,
                                  limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(ServiceFingerprint).where(
                ServiceFingerprint.program_id == program_id)
            if asset_value:
                stmt = stmt.where(ServiceFingerprint.asset_value == asset_value)
            rows = s.execute(stmt.order_by(ServiceFingerprint.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "port": r.port,
                     "protocol": r.protocol, "service": r.service,
                     "version": r.version, "fingerprint": r.fingerprint,
                     "source": r.source, "confidence": r.confidence,
                     "created_at": r.created_at} for r in rows]

    def list_network_timeline(self, program_id: int,
                              asset_value: str | None = None,
                              limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(NetworkTimeline).where(
                NetworkTimeline.program_id == program_id)
            if asset_value:
                stmt = stmt.where(NetworkTimeline.asset_value == asset_value)
            rows = s.execute(stmt.order_by(NetworkTimeline.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "event": r.event,
                     "old_value": r.old_value, "new_value": r.new_value,
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def record_port_scan(self, program_id: int, asset_value: str, ip: str,
                         port: int, protocol: str = "tcp", state: str = "open",
                         service: str = "", version: str = "",
                         tls_enabled: bool = False) -> int:
        with self.session() as s:
            r = s.execute(select(PortScan).where(
                PortScan.program_id == program_id,
                PortScan.asset_value == asset_value,
                PortScan.ip == ip, PortScan.port == port,
                PortScan.protocol == protocol)).scalar_one_or_none()
            if r is None:
                r = PortScan(program_id=program_id, asset_value=asset_value,
                             ip=ip, port=port, protocol=protocol, state=state,
                             service=service, version=version,
                             tls_enabled=tls_enabled)
                s.add(r)
            else:
                r.state = state
                r.service = service or r.service
                r.version = version or r.version
                r.tls_enabled = tls_enabled
                r.last_seen = _now()
                r.observed_at = r.last_seen
            s.commit()
            return r.id

    def record_network_service(self, program_id: int, asset_value: str,
                               ip: str, port: int, protocol: str = "tcp",
                               service: str = "", category: str = "other",
                               version: str = "", risk_level: str = "informational",
                               confidence: int = 50,
                               source: str = "network") -> int:
        with self.session() as s:
            r = s.execute(select(NetworkService).where(
                NetworkService.program_id == program_id,
                NetworkService.asset_value == asset_value,
                NetworkService.ip == ip, NetworkService.port == port,
                NetworkService.protocol == protocol,
                NetworkService.service == service)).scalar_one_or_none()
            if r is None:
                r = NetworkService(program_id=program_id,
                                   asset_value=asset_value, ip=ip, port=port,
                                   protocol=protocol, service=service,
                                   category=category, version=version,
                                   risk_level=risk_level, confidence=confidence,
                                   source=source)
                s.add(r)
            else:
                r.category = category or r.category
                r.version = version or r.version
                r.risk_level = risk_level or r.risk_level
                r.confidence = confidence
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_banner_evidence(self, program_id: int, asset_value: str,
                               ip: str, port: int, protocol: str,
                               raw: str, digest: str,
                               source: str = "network") -> int:
        with self.session() as s:
            r = BannerEvidence(program_id=program_id, asset_value=asset_value,
                               ip=ip, port=port, protocol=protocol, raw=raw,
                               digest=digest, source=source)
            s.add(r)
            s.commit()
            return r.id

    def record_service_version(self, program_id: int, asset_value: str,
                               service: str, product: str, version: str,
                               confidence: int = 50,
                               source: str = "network") -> int:
        with self.session() as s:
            r = ServiceVersion(program_id=program_id, asset_value=asset_value,
                               service=service, product=product, version=version,
                               confidence=confidence, source=source)
            s.add(r)
            s.commit()
            return r.id

    def record_network_exposure(self, program_id: int, asset_value: str,
                                exposure_type: str, severity: str,
                                score: int, evidence: dict | None = None,
                                source: str = "network") -> int:
        payload = json.dumps(evidence or {}, sort_keys=True, default=str)
        with self.session() as s:
            r = s.execute(select(NetworkExposure).where(
                NetworkExposure.program_id == program_id,
                NetworkExposure.asset_value == asset_value,
                NetworkExposure.exposure_type == exposure_type)).scalar_one_or_none()
            if r is None:
                r = NetworkExposure(program_id=program_id,
                                    asset_value=asset_value,
                                    exposure_type=exposure_type,
                                    severity=severity, score=score,
                                    evidence=payload, source=source)
                s.add(r)
            else:
                r.severity = severity
                r.score = score
                r.evidence = payload
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def list_port_scans(self, program_id: int, asset_value: str | None = None,
                        limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(PortScan).where(PortScan.program_id == program_id)
            if asset_value:
                stmt = stmt.where(PortScan.asset_value == asset_value)
            rows = s.execute(stmt.order_by(PortScan.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "ip": r.ip,
                     "port": r.port, "protocol": r.protocol, "state": r.state,
                     "service": r.service, "version": r.version,
                     "tls_enabled": r.tls_enabled, "first_seen": r.first_seen,
                     "last_seen": r.last_seen, "observed_at": r.observed_at}
                    for r in rows]

    def list_network_services(self, program_id: int,
                              asset_value: str | None = None,
                              limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(NetworkService).where(
                NetworkService.program_id == program_id)
            if asset_value:
                stmt = stmt.where(NetworkService.asset_value == asset_value)
            rows = s.execute(stmt.order_by(NetworkService.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "ip": r.ip,
                     "port": r.port, "protocol": r.protocol, "service": r.service,
                     "category": r.category, "version": r.version,
                     "risk_level": r.risk_level, "confidence": r.confidence,
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def list_banner_evidence(self, program_id: int,
                             asset_value: str | None = None,
                             limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(BannerEvidence).where(
                BannerEvidence.program_id == program_id)
            if asset_value:
                stmt = stmt.where(BannerEvidence.asset_value == asset_value)
            rows = s.execute(stmt.order_by(BannerEvidence.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "ip": r.ip,
                     "port": r.port, "protocol": r.protocol, "raw": r.raw,
                     "digest": r.digest, "source": r.source,
                     "created_at": r.created_at} for r in rows]

    def list_service_versions(self, program_id: int,
                              asset_value: str | None = None,
                              limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(ServiceVersion).where(
                ServiceVersion.program_id == program_id)
            if asset_value:
                stmt = stmt.where(ServiceVersion.asset_value == asset_value)
            rows = s.execute(stmt.order_by(ServiceVersion.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value,
                     "service": r.service, "product": r.product,
                     "version": r.version, "confidence": r.confidence,
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def list_network_exposures(self, program_id: int,
                               asset_value: str | None = None,
                               limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(NetworkExposure).where(
                NetworkExposure.program_id == program_id)
            if asset_value:
                stmt = stmt.where(NetworkExposure.asset_value == asset_value)
            rows = s.execute(stmt.order_by(NetworkExposure.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value,
                     "exposure_type": r.exposure_type, "severity": r.severity,
                     "score": r.score, "evidence": json.loads(r.evidence or "{}"),
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def record_email_infrastructure(self, program_id: int, domain: str,
                                    mx: list[str] | None = None,
                                    spf: str = "", dmarc: str = "",
                                    dkim: list[str] | None = None,
                                    bimi: str = "", provider: str = "",
                                    policy: str = "", source: str = "dns",
                                    confidence: int = 80) -> int:
        mx_payload = json.dumps(mx or [])
        dkim_payload = json.dumps(dkim or [])
        with self.session() as s:
            r = s.execute(select(EmailInfrastructure).where(
                EmailInfrastructure.program_id == program_id,
                EmailInfrastructure.domain == domain)).scalar_one_or_none()
            if r is None:
                r = EmailInfrastructure(
                    program_id=program_id, domain=domain, mx=mx_payload,
                    spf=spf, dmarc=dmarc, dkim=dkim_payload, bimi=bimi,
                    provider=provider, policy=policy, source=source,
                    confidence=confidence)
                s.add(r)
            else:
                r.mx = mx_payload
                r.spf = spf
                r.dmarc = dmarc
                r.dkim = dkim_payload
                r.bimi = bimi
                r.provider = provider or r.provider
                r.policy = policy or r.policy
                r.source = source
                r.confidence = confidence
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_domain_metadata(self, program_id: int, domain: str,
                               registrar: str = "", registrant_org: str = "",
                               country: str = "", asn: str = "", org: str = "",
                               cloud: str = "", cdn: str = "",
                               metadata: dict | None = None,
                               source: str = "rdap+dns",
                               confidence: int = 80) -> int:
        payload = json.dumps(metadata or {}, sort_keys=True, default=str)
        with self.session() as s:
            r = s.execute(select(DomainMetadata).where(
                DomainMetadata.program_id == program_id,
                DomainMetadata.domain == domain)).scalar_one_or_none()
            if r is None:
                r = DomainMetadata(
                    program_id=program_id, domain=domain, registrar=registrar,
                    registrant_org=registrant_org, country=country, asn=asn,
                    org=org, cloud=cloud, cdn=cdn, details=payload,
                    source=source, confidence=confidence)
                s.add(r)
            else:
                r.registrar = registrar or r.registrar
                r.registrant_org = registrant_org or r.registrant_org
                r.country = country or r.country
                r.asn = asn or r.asn
                r.org = org or r.org
                r.cloud = cloud or r.cloud
                r.cdn = cdn or r.cdn
                r.details = payload
                r.source = source
                r.confidence = confidence
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_whois_history(self, program_id: int, domain: str,
                             registrar: str = "", registrant_org: str = "",
                             country: str = "", nameservers: list[str] | None = None,
                             statuses: list[str] | None = None,
                             events: list[dict] | None = None,
                             source: str = "rdap") -> int:
        with self.session() as s:
            r = WhoisHistory(
                program_id=program_id, domain=domain, registrar=registrar,
                registrant_org=registrant_org, country=country,
                nameservers=json.dumps(nameservers or []),
                statuses=json.dumps(statuses or []),
                events=json.dumps(events or []), source=source)
            s.add(r)
            s.commit()
            return r.id

    def record_mail_security_finding(self, program_id: int, domain: str,
                                     check: str, severity: str, score: int,
                                     evidence: dict | None = None,
                                     source: str = "dns") -> int:
        payload = json.dumps(evidence or {}, sort_keys=True, default=str)
        with self.session() as s:
            r = s.execute(select(MailSecurityFinding).where(
                MailSecurityFinding.program_id == program_id,
                MailSecurityFinding.domain == domain,
                MailSecurityFinding.check == check)).scalar_one_or_none()
            if r is None:
                r = MailSecurityFinding(
                    program_id=program_id, domain=domain, check=check,
                    severity=severity, score=score, evidence=payload,
                    source=source)
                s.add(r)
            else:
                r.severity = severity
                r.score = score
                r.evidence = payload
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def list_email_infrastructure(self, program_id: int,
                                  domain: str | None = None,
                                  limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(EmailInfrastructure).where(
                EmailInfrastructure.program_id == program_id)
            if domain:
                stmt = stmt.where(EmailInfrastructure.domain == domain)
            rows = s.execute(stmt.order_by(EmailInfrastructure.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "domain": r.domain,
                     "mx": json.loads(r.mx or "[]"), "spf": r.spf,
                     "dmarc": r.dmarc, "dkim": json.loads(r.dkim or "[]"),
                     "bimi": r.bimi, "provider": r.provider,
                     "policy": r.policy, "source": r.source,
                     "confidence": r.confidence, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def latest_email_infrastructure(self, program_id: int,
                                    domain: str) -> dict | None:
        rows = self.list_email_infrastructure(program_id, domain, limit=1)
        return rows[0] if rows else None

    def list_domain_metadata(self, program_id: int, domain: str | None = None,
                             limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(DomainMetadata).where(
                DomainMetadata.program_id == program_id)
            if domain:
                stmt = stmt.where(DomainMetadata.domain == domain)
            rows = s.execute(stmt.order_by(DomainMetadata.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "domain": r.domain, "registrar": r.registrar,
                     "registrant_org": r.registrant_org, "country": r.country,
                     "asn": r.asn, "org": r.org, "cloud": r.cloud,
                     "cdn": r.cdn, "metadata": json.loads(r.details or "{}"),
                     "source": r.source, "confidence": r.confidence,
                     "first_seen": r.first_seen, "last_seen": r.last_seen}
                    for r in rows]

    def latest_domain_metadata(self, program_id: int,
                               domain: str) -> dict | None:
        rows = self.list_domain_metadata(program_id, domain, limit=1)
        return rows[0] if rows else None

    def list_whois_history(self, program_id: int, domain: str | None = None,
                           limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(WhoisHistory).where(
                WhoisHistory.program_id == program_id)
            if domain:
                stmt = stmt.where(WhoisHistory.domain == domain)
            rows = s.execute(stmt.order_by(WhoisHistory.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "domain": r.domain, "registrar": r.registrar,
                     "registrant_org": r.registrant_org, "country": r.country,
                     "nameservers": json.loads(r.nameservers or "[]"),
                     "statuses": json.loads(r.statuses or "[]"),
                     "events": json.loads(r.events or "[]"),
                     "source": r.source, "observed_at": r.observed_at}
                    for r in rows]

    def list_mail_security_findings(self, program_id: int,
                                    domain: str | None = None,
                                    limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(MailSecurityFinding).where(
                MailSecurityFinding.program_id == program_id)
            if domain:
                stmt = stmt.where(MailSecurityFinding.domain == domain)
            rows = s.execute(stmt.order_by(MailSecurityFinding.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "domain": r.domain, "check": r.check,
                     "severity": r.severity, "score": r.score,
                     "evidence": json.loads(r.evidence or "{}"),
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def record_web_parameter(self, program_id: int, asset_value: str,
                             url: str, method: str, name: str,
                             location: str = "query",
                             parameter_type: str = "other",
                             value_hash: str = "", sample: str = "",
                             source: str = "web") -> int:
        with self.session() as s:
            r = s.execute(select(WebParameter).where(
                WebParameter.program_id == program_id,
                WebParameter.asset_value == asset_value,
                WebParameter.url == url,
                WebParameter.method == method,
                WebParameter.name == name,
                WebParameter.location == location)).scalar_one_or_none()
            if r is None:
                r = WebParameter(
                    program_id=program_id, asset_value=asset_value, url=url,
                    method=method, name=name, location=location,
                    parameter_type=parameter_type, value_hash=value_hash,
                    sample=sample, source=source)
                s.add(r)
            else:
                r.parameter_type = parameter_type or r.parameter_type
                r.value_hash = value_hash or r.value_hash
                r.sample = sample or r.sample
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_robots_entry(self, program_id: int, asset_value: str,
                            path: str, entry_type: str = "disallow",
                            description: str = "",
                            source: str = "robots") -> int:
        with self.session() as s:
            r = s.execute(select(RobotsEntry).where(
                RobotsEntry.program_id == program_id,
                RobotsEntry.asset_value == asset_value,
                RobotsEntry.path == path,
                RobotsEntry.entry_type == entry_type)).scalar_one_or_none()
            if r is None:
                r = RobotsEntry(
                    program_id=program_id, asset_value=asset_value, path=path,
                    entry_type=entry_type, description=description,
                    source=source)
                s.add(r)
            else:
                r.description = description or r.description
                r.source = source
            s.commit()
            return r.id

    def record_sitemap_url(self, program_id: int, asset_value: str,
                           url: str, priority: str = "",
                           lastmod: str = "", change_frequency: str = "",
                           source: str = "sitemap") -> int:
        with self.session() as s:
            r = s.execute(select(SitemapURL).where(
                SitemapURL.program_id == program_id,
                SitemapURL.asset_value == asset_value,
                SitemapURL.url == url)).scalar_one_or_none()
            if r is None:
                r = SitemapURL(
                    program_id=program_id, asset_value=asset_value, url=url,
                    priority=priority, lastmod=lastmod,
                    change_frequency=change_frequency, change_type="new",
                    source=source)
                s.add(r)
            else:
                changed = bool(lastmod and r.lastmod and lastmod != r.lastmod)
                r.change_type = "updated" if changed else r.change_type
                r.previous_lastmod = r.lastmod if changed else r.previous_lastmod
                r.priority = priority or r.priority
                r.lastmod = lastmod or r.lastmod
                r.change_frequency = change_frequency or r.change_frequency
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_favicon_fingerprint(self, program_id: int, asset_value: str,
                                   url: str, sha256: str, size: int = 0,
                                   content_type: str = "",
                                   technology: list[str] | None = None,
                                   related_domains: list[str] | None = None,
                                   source: str = "favicon") -> int:
        tech_payload = json.dumps(technology or [])
        domains_payload = json.dumps(related_domains or [])
        with self.session() as s:
            r = s.execute(select(FaviconFingerprint).where(
                FaviconFingerprint.program_id == program_id,
                FaviconFingerprint.asset_value == asset_value,
                FaviconFingerprint.sha256 == sha256)).scalar_one_or_none()
            if r is None:
                r = FaviconFingerprint(
                    program_id=program_id, asset_value=asset_value, url=url,
                    sha256=sha256, size=size, content_type=content_type,
                    technology=tech_payload, related_domains=domains_payload,
                    source=source)
                s.add(r)
            else:
                r.url = url or r.url
                r.size = size or r.size
                r.content_type = content_type or r.content_type
                r.technology = tech_payload
                r.related_domains = domains_payload
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def record_technology_stack(self, program_id: int, asset_value: str,
                                name: str, category: str = "framework",
                                version: str = "", method: str = "signature",
                                confidence: int = 50,
                                source: str = "web") -> int:
        with self.session() as s:
            r = s.execute(select(TechnologyStack).where(
                TechnologyStack.program_id == program_id,
                TechnologyStack.asset_value == asset_value,
                TechnologyStack.name == name,
                TechnologyStack.category == category)).scalar_one_or_none()
            if r is None:
                r = TechnologyStack(
                    program_id=program_id, asset_value=asset_value, name=name,
                    category=category, version=version, method=method,
                    confidence=confidence, source=source)
                s.add(r)
            else:
                r.version = version or r.version
                r.method = method or r.method
                r.confidence = confidence or r.confidence
                r.source = source
                r.last_seen = _now()
            s.commit()
            return r.id

    def list_web_parameters(self, program_id: int,
                            asset_value: str | None = None,
                            parameter_type: str | None = None,
                            limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(WebParameter).where(
                WebParameter.program_id == program_id)
            if asset_value:
                stmt = stmt.where(WebParameter.asset_value == asset_value)
            if parameter_type:
                stmt = stmt.where(WebParameter.parameter_type == parameter_type)
            rows = s.execute(stmt.order_by(WebParameter.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "url": r.url,
                     "method": r.method, "name": r.name,
                     "location": r.location, "parameter_type": r.parameter_type,
                     "value_hash": r.value_hash, "sample": r.sample,
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def list_robots_entries(self, program_id: int,
                            asset_value: str | None = None,
                            limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(RobotsEntry).where(
                RobotsEntry.program_id == program_id)
            if asset_value:
                stmt = stmt.where(RobotsEntry.asset_value == asset_value)
            rows = s.execute(stmt.order_by(RobotsEntry.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "path": r.path,
                     "entry_type": r.entry_type, "description": r.description,
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def list_sitemap_urls(self, program_id: int,
                          asset_value: str | None = None,
                          limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(SitemapURL).where(
                SitemapURL.program_id == program_id)
            if asset_value:
                stmt = stmt.where(SitemapURL.asset_value == asset_value)
            rows = s.execute(stmt.order_by(SitemapURL.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "url": r.url,
                     "priority": r.priority, "lastmod": r.lastmod,
                     "change_frequency": r.change_frequency,
                     "change_type": r.change_type,
                     "previous_lastmod": r.previous_lastmod,
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def list_favicon_fingerprints(self, program_id: int,
                                  asset_value: str | None = None,
                                  limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(FaviconFingerprint).where(
                FaviconFingerprint.program_id == program_id)
            if asset_value:
                stmt = stmt.where(FaviconFingerprint.asset_value == asset_value)
            rows = s.execute(stmt.order_by(FaviconFingerprint.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "url": r.url,
                     "sha256": r.sha256, "size": r.size,
                     "content_type": r.content_type,
                     "technology": json.loads(r.technology or "[]"),
                     "related_domains": json.loads(r.related_domains or "[]"),
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def list_technology_stacks(self, program_id: int,
                               asset_value: str | None = None,
                               category: str | None = None,
                               limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(TechnologyStack).where(
                TechnologyStack.program_id == program_id)
            if asset_value:
                stmt = stmt.where(TechnologyStack.asset_value == asset_value)
            if category:
                stmt = stmt.where(TechnologyStack.category == category)
            rows = s.execute(stmt.order_by(TechnologyStack.id.desc()).limit(
                limit)).scalars().all()
            return [{"id": r.id, "asset_value": r.asset_value, "name": r.name,
                     "category": r.category, "version": r.version,
                     "method": r.method, "confidence": r.confidence,
                     "source": r.source, "first_seen": r.first_seen,
                     "last_seen": r.last_seen} for r in rows]

    def record_dns(self, asset_value: str, record_type: str, name: str,
                   value: str, ttl: int = 0, source: str = "resolver",
                   batch: str = "", asset_id: int | None = None) -> int:
        with self.session() as s:
            r = DnsRecord(asset_id=asset_id, asset_value=asset_value,
                          record_type=record_type,
                          name=name, value=value, ttl=ttl, source=source,
                          batch=batch or f"batch_{uuid.uuid4().hex}")
            s.add(r)
            s.commit()
            return r.id

    def list_dns(self, asset_value: str, limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(DnsRecord).where(
                DnsRecord.asset_value == asset_value)
                .order_by(DnsRecord.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                     "record_type": r.record_type, "name": r.name,
                     "value": r.value, "ttl": r.ttl, "source": r.source,
                     "batch": r.batch, "observed_at": r.observed_at} for r in rows]

    def list_dns_for_targets(self, asset_values: list[str], limit: int = 5000) -> list[dict]:
        values = [v for v in (asset_values or []) if v]
        if not values:
            return []
        with self.session() as s:
            rows = s.execute(select(DnsRecord).where(
                DnsRecord.asset_value.in_(values))
                .order_by(DnsRecord.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                     "record_type": r.record_type, "name": r.name,
                     "value": r.value, "ttl": r.ttl, "source": r.source,
                     "batch": r.batch, "observed_at": r.observed_at} for r in rows]

    def record_cert(self, asset_value: str, serial: str, subject: str,
                    issuer: str, sans: list[str], not_before: str,
                    not_after: str, sha256: str = "",
                    source: str = "tls", asset_id: int | None = None,
                    pem: str = "") -> int:
        with self.session() as s:
            r = CertRecord(asset_id=asset_id, asset_value=asset_value,
                           serial=serial, subject=subject,
                           issuer=issuer, sans=json.dumps(sans),
                           not_before=not_before, not_after=not_after,
                           sha256=sha256, pem=pem, source=source)
            s.add(r)
            s.commit()
            return r.id

    def list_certs(self, asset_value: str, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(CertRecord).where(
                CertRecord.asset_value == asset_value)
                .order_by(CertRecord.id.desc()).limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id, "serial": r.serial,
                     "subject": r.subject,
                     "issuer": r.issuer, "sans": json.loads(r.sans or "[]"),
                     "not_before": r.not_before, "not_after": r.not_after,
                     "sha256": r.sha256, "pem": r.pem,
                     "observed_at": r.observed_at}
                    for r in rows]

    def list_certs_for_targets(self, asset_values: list[str], limit: int = 5000) -> list[dict]:
        values = [v for v in (asset_values or []) if v]
        if not values:
            return []
        with self.session() as s:
            rows = s.execute(select(CertRecord).where(
                CertRecord.asset_value.in_(values))
                .order_by(CertRecord.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id, "serial": r.serial,
                     "subject": r.subject,
                     "issuer": r.issuer, "sans": json.loads(r.sans or "[]"),
                     "not_before": r.not_before, "not_after": r.not_after,
                     "sha256": r.sha256, "pem": r.pem,
                     "observed_at": r.observed_at}
                    for r in rows]

    def record_tech(self, asset_value: str, name: str, category: str = "other",
                    version: str = "", method: str = "signature",
                    confidence: int = 50) -> int:
        with self.session() as s:
            r = TechHit(asset_value=asset_value, name=name, category=category,
                        version=version, method=method, confidence=confidence)
            s.add(r)
            s.commit()
            return r.id

    def list_tech(self, asset_value: str, limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(TechHit).where(
                TechHit.asset_value == asset_value)
                .order_by(TechHit.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "name": r.name, "category": r.category,
                     "version": r.version, "method": r.method,
                     "confidence": r.confidence} for r in rows]

    def relate(self, program_id: int, src_type: str, src_value: str,
               dst_type: str, dst_value: str, relation: str,
               confidence: int = 50) -> int:
        src_value = src_value.strip().lower().rstrip(".")
        dst_value = dst_value.strip().lower().rstrip(".")
        with self.session() as s:
            existing = s.execute(select(AssetRelation).where(
                AssetRelation.program_id == program_id,
                AssetRelation.src_value == src_value,
                AssetRelation.dst_value == dst_value,
                AssetRelation.relation == relation)).scalar_one_or_none()
            if existing:
                return existing.id
            src = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == src_value)).scalar_one_or_none()
            dst = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == dst_value)).scalar_one_or_none()
            r = AssetRelation(program_id=program_id, src_id=src.id if src else None,
                              dst_id=dst.id if dst else None,
                              src_type=src_type, src_value=src_value,
                              dst_type=dst_type, dst_value=dst_value,
                              relation=relation, confidence=confidence)
            s.add(r)
            s.commit()
            return r.id

    def list_relations(self, program_id: int, limit: int = 500,
                       asset_value: str | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(AssetRelation).where(
                AssetRelation.program_id == program_id)
            if asset_value:
                stmt = stmt.where(
                    (AssetRelation.src_value == asset_value) |
                    (AssetRelation.dst_value == asset_value))
            rows = s.execute(stmt.order_by(AssetRelation.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "src_id": r.src_id, "dst_id": r.dst_id,
                     "src_type": r.src_type, "src_value": r.src_value,
                     "dst_type": r.dst_type, "dst_value": r.dst_value,
                     "relation": r.relation, "confidence": r.confidence}
                    for r in rows]

    def add_timeline(self, program_id: int, asset_value: str, event: str,
                     old_value: str = "", new_value: str = "",
                     source: str = "manual", asset_id: int | None = None) -> int:
        with self.session() as s:
            r = AssetTimeline(program_id=program_id,
                              asset_id=asset_id, asset_value=asset_value,
                              event=event, old_value=old_value,
                              new_value=new_value, source=source)
            s.add(r)
            s.commit()
            return r.id

    def list_timeline(self, program_id: int, asset_value: str | None = None,
                      limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(AssetTimeline).where(AssetTimeline.program_id == program_id)
            if asset_value:
                stmt = stmt.where(AssetTimeline.asset_value == asset_value)
            rows = s.execute(stmt.order_by(AssetTimeline.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                     "asset_value": r.asset_value, "event": r.event,
                     "old_value": r.old_value, "new_value": r.new_value,
                     "source": r.source, "created_at": r.created_at} for r in rows]

    def score_asset(self, program_id: int, asset_value: str, exposure: int,
                    tech_risk: int, importance: int, auth_presence: int,
                    sensitivity: int, reasons: list[str]) -> int:
        total = max(0, min(100, exposure + tech_risk + importance
                           + auth_presence + sensitivity))
        with self.session() as s:
            row = s.execute(select(IntelligenceScore).where(
                IntelligenceScore.program_id == program_id,
                IntelligenceScore.asset_value == asset_value
            )).scalar_one_or_none()
            if row:
                row.update(exposure=exposure, tech_risk=tech_risk,
                           importance=importance, auth_presence=auth_presence,
                           sensitivity=sensitivity, total=total,
                           reasons=json.dumps(reasons),
                           computed_at=_now())
            else:
                s.add(IntelligenceScore(
                    program_id=program_id, asset_value=asset_value,
                    exposure=exposure, tech_risk=tech_risk,
                    importance=importance, auth_presence=auth_presence,
                    sensitivity=sensitivity, total=total,
                    reasons=json.dumps(reasons)))
            s.commit()
            return total

    def list_scores(self, program_id: int, limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(IntelligenceScore).where(
                IntelligenceScore.program_id == program_id)
                .order_by(IntelligenceScore.total.desc()).limit(limit)).scalars().all()
            return [{"asset_value": r.asset_value, "exposure": r.exposure,
                     "tech_risk": r.tech_risk, "importance": r.importance,
                     "auth_presence": r.auth_presence,
                     "sensitivity": r.sensitivity, "total": r.total,
                     "reasons": json.loads(r.reasons or "[]")} for r in rows]

    def upsert_target(self, program_id: int, value: str, type_: str = "subdomain",
                      owner: str = "", criticality: int = 0,
                      metadata: dict | None = None) -> int:
        value = normalize_hostname(value)
        if is_wildcard_hostname(value):
            type_ = "wildcard"
            base = value[2:]
            if not valid_hostname(base):
                raise ValueError(f"invalid wildcard target: {value!r}")
        elif type_ in ("subdomain", "domain") and not valid_hostname(value):
            raise ValueError(f"invalid {type_} target: {value!r}")
        with self.session() as s:
            t = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == value)).scalar_one_or_none()
            if t:
                t.last_seen = _now()
                t.owner = owner or t.owner
                t.criticality = max(t.criticality, criticality)
                if metadata:
                    t.details = json.dumps(metadata, default=str)
            else:
                t = Target(program_id=program_id, value=value, type=type_,
                           owner=owner, criticality=criticality,
                           tags="[]",
                           details=json.dumps(metadata or {}, default=str))
                s.add(t)
                s.flush()
                s.add(AssetTimeline(program_id=program_id, asset_id=t.id,
                                    asset_value=value,
                                    event="asset_created", source="intel"))
            s.commit()
            return t.id

    def expand_wildcard_targets(self, program_id: int, limit: int = 200) -> dict:
        """Resolve wildcard targets (*.example.com) into concrete subdomains.

        Brute-forces common subdomain names from ``scanner/content_wordlist.txt``
        and inserts each resolvable host as a ``subdomain`` target. Wildcard
        roots are left in place. Only run this on targets you own or are
        explicitly authorized to test.
        """
        wordlist_path = Path(__file__).resolve().parent.parent / "content_wordlist.txt"
        try:
            names = [
                line.strip()
                for line in wordlist_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.startswith("#")
            ][:limit]
        except OSError:
            names = ["www", "api", "dev", "staging", "test", "mail", "ftp", "blog"]

        expanded: list[str] = []
        wildcard_rows = self.list_targets(program_id, type_="wildcard", limit=500)
        for row in wildcard_rows:
            pattern = row["value"]
            if not is_wildcard_hostname(pattern):
                continue
            base = pattern[2:]
            for name in names:
                candidate = f"{name}.{base}"
                if not valid_hostname(candidate):
                    continue
                try:
                    socket.getaddrinfo(candidate, None)
                except (socket.gaierror, UnicodeEncodeError, OSError):
                    continue
                self.upsert_target(program_id, candidate, "subdomain")
                expanded.append(candidate)

        return {"program_id": program_id, "expanded": expanded, "count": len(expanded)}

    def list_targets(self, program_id: int, type_: str | None = None,
                     limit: int = 500, offset: int = 0, status: str | None = None,
                     tag: str | None = None,
                     min_criticality: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Target).where(Target.program_id == program_id)
            if type_:
                stmt = stmt.where(Target.type == type_)
            if status:
                stmt = stmt.where(Target.status == status)
            if tag:
                stmt = stmt.where(Target.tags.like(f'%"{tag.lower()}"%'))
            if min_criticality is not None:
                stmt = stmt.where(Target.criticality >= int(min_criticality))
            rows = s.execute(stmt.order_by(Target.criticality.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": t.id, "value": t.value, "type": t.type,
                     "owner": t.owner, "criticality": t.criticality,
                     "status": t.status,
                     "tags": json.loads(t.tags or "[]"),
                     "metadata": json.loads(t.details or "{}"),
                     "first_seen": t.first_seen, "last_seen": t.last_seen}
                    for t in rows]

    def get_target(self, program_id: int, value: str) -> dict | None:
        value = value.strip().lower().rstrip(".")
        with self.session() as s:
            t = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == value)).scalar_one_or_none()
            if t is None:
                return None
            return {"id": t.id, "value": t.value, "type": t.type,
                    "owner": t.owner, "criticality": t.criticality,
                    "status": t.status,
                    "tags": json.loads(t.tags or "[]"),
                    "metadata": json.loads(t.details or "{}"),
                    "first_seen": t.first_seen, "last_seen": t.last_seen}

    def get_target_by_id(self, program_id: int, asset_id: int) -> dict | None:
        with self.session() as s:
            t = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.id == asset_id)).scalar_one_or_none()
            if t is None:
                return None
            return {"id": t.id, "value": t.value, "type": t.type,
                    "owner": t.owner, "criticality": t.criticality,
                    "status": t.status,
                    "tags": json.loads(t.tags or "[]"),
                    "metadata": json.loads(t.details or "{}"),
                    "first_seen": t.first_seen, "last_seen": t.last_seen}

    def update_target(self, program_id: int, value: str,
                      owner: str | None = None, criticality: int | None = None,
                      status: str | None = None, details: dict | None = None,
                      event: str = "asset_updated") -> int:
        value = value.strip().lower().rstrip(".")
        with self.session() as s:
            t = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == value)).scalar_one_or_none()
            if t is None:
                return 0
            old = t.criticality
            if owner is not None:
                t.owner = owner
            if criticality is not None:
                t.criticality = max(0, min(100, int(criticality)))
            if status is not None:
                t.status = status
            if details is not None:
                t.details = json.dumps(details, default=str)
            t.last_seen = _now()
            if criticality is not None and old != t.criticality:
                s.add(AssetTimeline(
                    program_id=program_id, asset_id=t.id, asset_value=value,
                    event="criticality_changed", old_value=str(old),
                    new_value=str(t.criticality), source="asset_intel"))
            s.add(AssetHistory(program_id=program_id, asset_id=t.id,
                               asset_value=value, event=event,
                               payload=json.dumps({
                                   "owner": t.owner,
                                   "criticality": t.criticality,
                                   "status": t.status,
                                   "details": json.loads(t.details or "{}")},
                                   default=str)))
            s.commit()
            return t.id

    def add_asset_tag(self, program_id: int, asset_value: str, tag: str,
                      source: str = "manual") -> int:
        asset_value = asset_value.strip().lower().rstrip(".")
        tag = tag.strip().lower()
        with self.session() as s:
            target = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == asset_value)).scalar_one_or_none()
            row = s.execute(select(AssetTag).where(
                AssetTag.program_id == program_id,
                AssetTag.asset_value == asset_value,
                AssetTag.tag == tag, AssetTag.source == source)).scalar_one_or_none()
            if row:
                return row.id
            row = AssetTag(program_id=program_id,
                           asset_id=target.id if target else None,
                           asset_value=asset_value, tag=tag, source=source)
            s.add(row)
            if target:
                tags = json.loads(target.tags or "[]")
                if tag not in tags:
                    tags.append(tag)
                    target.tags = json.dumps(tags)
                s.add(AssetHistory(
                    program_id=program_id, asset_id=target.id,
                    asset_value=asset_value, event="tag_added",
                    payload=json.dumps({"tag": tag, "source": source})))
            s.commit()
            return row.id

    def remove_asset_tag(self, program_id: int, asset_value: str, tag: str,
                         source: str | None = None) -> bool:
        asset_value = asset_value.strip().lower().rstrip(".")
        tag = tag.strip().lower()
        with self.session() as s:
            stmt = select(AssetTag).where(
                AssetTag.program_id == program_id,
                AssetTag.asset_value == asset_value,
                AssetTag.tag == tag)
            if source is not None:
                stmt = stmt.where(AssetTag.source == source)
            row = s.execute(stmt).scalar_one_or_none()
            if not row:
                return False
            s.delete(row)
            target = s.execute(select(Target).where(
                Target.program_id == program_id,
                Target.value == asset_value)).scalar_one_or_none()
            if target:
                tags = [t for t in json.loads(target.tags or "[]") if t != tag]
                target.tags = json.dumps(tags)
                s.add(AssetHistory(
                    program_id=program_id, asset_id=target.id,
                    asset_value=asset_value, event="tag_removed",
                    payload=json.dumps({"tag": tag})))
            s.commit()
            return True

    def list_asset_tags(self, program_id: int,
                        asset_value: str | None = None,
                        limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(AssetTag).where(AssetTag.program_id == program_id)
            if asset_value:
                stmt = stmt.where(AssetTag.asset_value == asset_value)
            rows = s.execute(stmt.order_by(AssetTag.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                     "asset_value": r.asset_value, "tag": r.tag,
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def record_asset_history(self, program_id: int, asset_value: str,
                             event: str, payload: dict | None = None,
                             asset_id: int | None = None) -> int:
        with self.session() as s:
            row = AssetHistory(
                program_id=program_id, asset_id=asset_id,
                asset_value=asset_value, event=event,
                payload=json.dumps(payload or {}, default=str))
            s.add(row)
            s.commit()
            return row.id

    def list_asset_history(self, program_id: int,
                           asset_value: str | None = None,
                           limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(AssetHistory).where(
                AssetHistory.program_id == program_id)
            if asset_value:
                stmt = stmt.where(AssetHistory.asset_value == asset_value)
            rows = s.execute(stmt.order_by(AssetHistory.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                     "asset_value": r.asset_value,
                     "event": r.event,
                     "payload": json.loads(r.payload or "{}"),
                     "created_at": r.created_at} for r in rows]

    def cache_dns(self, host: str, rtype: str, value: str, ttl: int = 0,
                  source: str = "resolver") -> None:
        with self.session() as s:
            row = s.execute(select(DnsCache).where(
                DnsCache.host == host, DnsCache.rtype == rtype,
                DnsCache.value == value)).scalar_one_or_none()
            if row:
                row.ttl = ttl
                row.fetched_at = _now()
            else:
                s.add(DnsCache(host=host, rtype=rtype, value=value, ttl=ttl,
                               source=source))
            s.commit()

    def cached_dns(self, host: str, rtype: str) -> list[str]:
        with self.session() as s:
            rows = s.execute(select(DnsCache).where(
                DnsCache.host == host, DnsCache.rtype == rtype)).scalars().all()
            return [r.value for r in rows]

    def upsert_ip(self, ip: str, asn: str = "", org: str = "", cloud: str = "",
                  cdn: str = "", country: str = "", source: str = "offline") -> int:
        with self.session() as s:
            row = s.execute(select(IpInfo).where(IpInfo.ip == ip)).scalar_one_or_none()
            if row:
                row.asn = asn or row.asn
                row.org = org or row.org
                row.cloud = cloud or row.cloud
                row.cdn = cdn or row.cdn
                row.observed_at = _now()
            else:
                row = IpInfo(ip=ip, asn=asn, org=org, cloud=cloud, cdn=cdn,
                             country=country, source=source)
                s.add(row)
            s.commit()
            return row.id

    def list_ip(self, limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(IpInfo).order_by(IpInfo.id.desc())
                             .limit(limit)).scalars().all()
            return [{"ip": r.ip, "asn": r.asn, "org": r.org, "cloud": r.cloud,
                     "cdn": r.cdn, "country": r.country} for r in rows]

    def add_web_url(self, program_id: int, url: str, method: str = "GET",
                    status: int = 0, content_type: str = "", depth: int = 0,
                    params: list | None = None, forms: list | None = None,
                    headers: dict | None = None, response_hash: str = "",
                    body: str = "", source: str = "crawl") -> int:
        with self.session() as s:
            row = WebUrl(program_id=program_id, url=url, method=method,
                         status=status, content_type=content_type, depth=depth,
                         params=json.dumps(params or []),
                         forms=json.dumps(forms or []),
                         headers=json.dumps(headers or {}, default=str),
                         response_hash=response_hash, body=body, source=source)
            s.add(row)
            s.commit()
            return row.id

    def list_web_urls(self, program_id: int, limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(WebUrl).where(WebUrl.program_id == program_id)
                             .order_by(WebUrl.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "url": r.url, "method": r.method,
                     "status": r.status, "params": json.loads(r.params or "[]"),
                     "forms": json.loads(r.forms or "[]"),
                     "headers": json.loads(r.headers or "{}"),
                     "source": r.source, "body": r.body} for r in rows]

    def create_crawl_job(self, program_id: int, seed: str,
                         config: dict | None = None,
                         status: str = "queued") -> int:
        with self.session() as s:
            row = CrawlJob(program_id=program_id, seed=seed, status=status,
                           config=json.dumps(config or {}, default=str),
                           started_at=_now() if status == "running" else None)
            s.add(row)
            s.commit()
            return row.id

    def update_crawl_job(self, job_id: int, status: str,
                         stats: dict | None = None) -> None:
        with self.session() as s:
            row = s.get(CrawlJob, job_id)
            if row is None:
                return
            row.status = status
            stats = stats or {}
            row.pages = int(stats.get("pages", row.pages))
            row.urls = int(stats.get("urls", row.urls))
            row.params = int(stats.get("params", row.params))
            row.forms = int(stats.get("forms", row.forms))
            if status == "running" and not row.started_at:
                row.started_at = _now()
            if status in ("completed", "failed", "cancelled"):
                row.finished_at = _now()
            s.commit()

    def get_crawl_job(self, job_id: int) -> dict | None:
        with self.session() as s:
            row = s.get(CrawlJob, job_id)
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "seed": row.seed, "status": row.status,
                    "config": json.loads(row.config or "{}"),
                    "pages": row.pages, "urls": row.urls,
                    "params": row.params, "forms": row.forms,
                    "started_at": row.started_at,
                    "finished_at": row.finished_at,
                    "created_at": row.created_at}

    def list_crawl_jobs(self, program_id: int, limit: int = 100, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(CrawlJob).where(
                CrawlJob.program_id == program_id)
                .order_by(CrawlJob.id.desc()).limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "seed": r.seed,
                     "status": r.status,
                     "config": json.loads(r.config or "{}"),
                     "pages": r.pages, "urls": r.urls, "params": r.params,
                     "forms": r.forms, "started_at": r.started_at,
                     "finished_at": r.finished_at,
                     "created_at": r.created_at} for r in rows]

    def list_crawl_urls(self, program_id: int, job_id: int | None = None,
                        limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            stmt = select(CrawlUrl).join(CrawlJob).where(
                CrawlJob.program_id == program_id)
            if job_id is not None:
                stmt = stmt.where(CrawlUrl.job_id == job_id)
            rows = s.execute(stmt.order_by(CrawlUrl.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "job_id": r.job_id, "url": r.url,
                     "method": r.method, "status": r.status,
                     "content_type": r.content_type, "depth": r.depth,
                     "priority": r.priority,
                     "discovered_from": r.discovered_from,
                     "response_id": r.response_id,
                     "request_headers": json.loads(r.request_headers or "{}"),
                     "response_headers": json.loads(r.response_headers or "{}"),
                      "body_sha256": r.body_sha256, "body_size": r.body_size,
                      "body": r.body,
                      "dom_snapshot": r.dom_snapshot, "error": r.error,
                      "fetched_at": r.fetched_at} for r in rows]

    def get_crawl_url(self, program_id: int, url_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(CrawlUrl).join(CrawlJob).where(
                CrawlJob.program_id == program_id,
                CrawlUrl.id == url_id)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "job_id": row.job_id, "url": row.url,
                    "method": row.method, "status": row.status,
                    "content_type": row.content_type,
                    "request_headers": json.loads(row.request_headers or "{}"),
                    "response_headers": json.loads(row.response_headers or "{}"),
                    "body_sha256": row.body_sha256, "body_size": row.body_size,
                    "dom_snapshot": row.dom_snapshot, "error": row.error,
                    "fetched_at": row.fetched_at}

    def record_crawl_url(self, job_id: int, url: str, method: str = "GET",
                         status: int = 0, content_type: str = "",
                         depth: int = 0, priority: int = 50,
                         discovered_from: str = "seed",
                         response_id: int | None = None,
                         request_headers: dict | None = None,
                         response_headers: dict | None = None,
                         body_sha256: str = "", body_size: int = 0,
                         body: str = "", dom_snapshot: str = "",
                         error: str = "", fetched_at: str | None = None
                         ) -> int:
        with self.session() as s:
            row = s.execute(select(CrawlUrl).where(
                CrawlUrl.job_id == job_id, CrawlUrl.url == url)).scalar_one_or_none()
            if row is None:
                row = CrawlUrl(job_id=job_id, url=url)
                s.add(row)
            row.method = method
            row.status = status
            row.content_type = content_type
            row.depth = depth
            row.priority = priority
            row.discovered_from = discovered_from
            row.response_id = response_id
            row.request_headers = json.dumps(request_headers or {}, default=str)
            row.response_headers = json.dumps(response_headers or {}, default=str)
            row.body_sha256 = body_sha256
            row.body_size = body_size
            row.body = body
            row.dom_snapshot = dom_snapshot
            row.error = error
            row.fetched_at = fetched_at or _now()
            s.commit()
            return row.id

    def record_crawl_param(self, url_id: int, name: str,
                           location: str = "query",
                           value_sample: str = "") -> int:
        with self.session() as s:
            row = s.execute(select(CrawlParam).where(
                CrawlParam.url_id == url_id, CrawlParam.name == name,
                CrawlParam.location == location)).scalar_one_or_none()
            if row is None:
                row = CrawlParam(url_id=url_id, name=name,
                                 location=location,
                                 value_sample=(value_sample or "")[:200])
                s.add(row)
            else:
                row.value_sample = (value_sample or "")[:200]
            s.commit()
            return row.id

    def record_crawl_form(self, url_id: int, action: str, method: str,
                          fields: list | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(CrawlForm).where(
                CrawlForm.url_id == url_id, CrawlForm.action == action,
                CrawlForm.method == method)).scalar_one_or_none()
            if row is None:
                row = CrawlForm(url_id=url_id, action=action, method=method,
                                fields=json.dumps(fields or []))
                s.add(row)
            else:
                row.fields = json.dumps(fields or [])
            s.commit()
            return row.id

    def record_crawl_param_for_url(self, job_id: int, url: str, name: str,
                                   location: str = "query",
                                   value_sample: str = "") -> int:
        with self.session() as s:
            row = s.execute(select(CrawlUrl).where(
                CrawlUrl.job_id == job_id, CrawlUrl.url == url)).scalar_one_or_none()
            if row is None:
                row = CrawlUrl(job_id=job_id, url=url)
                s.add(row)
                s.flush()
            param = s.execute(select(CrawlParam).where(
                CrawlParam.url_id == row.id, CrawlParam.name == name,
                CrawlParam.location == location)).scalar_one_or_none()
            if param is None:
                param = CrawlParam(url_id=row.id, name=name,
                                   location=location,
                                   value_sample=(value_sample or "")[:200])
                s.add(param)
            else:
                param.value_sample = (value_sample or "")[:200]
            s.commit()
            return param.id

    def record_crawl_form_for_url(self, job_id: int, url: str, action: str,
                                  method: str,
                                  fields: list | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(CrawlUrl).where(
                CrawlUrl.job_id == job_id, CrawlUrl.url == url)).scalar_one_or_none()
            if row is None:
                row = CrawlUrl(job_id=job_id, url=url)
                s.add(row)
                s.flush()
            form = s.execute(select(CrawlForm).where(
                CrawlForm.url_id == row.id, CrawlForm.action == action,
                CrawlForm.method == method)).scalar_one_or_none()
            if form is None:
                form = CrawlForm(url_id=row.id, action=action, method=method,
                                 fields=json.dumps(fields or []))
                s.add(form)
            else:
                form.fields = json.dumps(fields or [])
            s.commit()
            return form.id

    def list_crawl_params(self, program_id: int, job_id: int | None = None,
                          limit: int = 1000, offset: int = 0) -> list[dict]:
        with self.session() as s:
            stmt = select(CrawlParam).join(CrawlUrl).join(CrawlJob).where(
                CrawlJob.program_id == program_id)
            if job_id is not None:
                stmt = stmt.where(CrawlUrl.job_id == job_id)
            rows = s.execute(stmt.order_by(CrawlParam.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "url_id": r.url_id, "name": r.name,
                     "location": r.location, "value_sample": r.value_sample}
                    for r in rows]

    def list_crawl_forms(self, program_id: int, job_id: int | None = None,
                         limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            stmt = select(CrawlForm).join(CrawlUrl).join(CrawlJob).where(
                CrawlJob.program_id == program_id)
            if job_id is not None:
                stmt = stmt.where(CrawlUrl.job_id == job_id)
            rows = s.execute(stmt.order_by(CrawlForm.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "url_id": r.url_id, "action": r.action,
                     "method": r.method,
                     "fields": json.loads(r.fields or "[]")} for r in rows]

    def record_http_observation(self, program_id: int, url_id: int, kind: str,
                                key: str = "", value: str = "",
                                severity: str = "info", rule_id: str = "",
                                evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(HttpObservation).where(
                HttpObservation.url_id == url_id,
                HttpObservation.kind == kind,
                HttpObservation.key == (key or ""),
                HttpObservation.rule_id == (rule_id or ""))).scalar_one_or_none()
            if row is None:
                row = HttpObservation(
                    program_id=program_id, url_id=url_id, kind=kind,
                    key=(key or "")[:200], rule_id=(rule_id or "")[:100])
                s.add(row)
            row.value = (value or "")[:4000]
            row.severity = (severity or "info")[:20]
            row.evidence = json.dumps(evidence or {}, default=str)[:20000]
            s.commit()
            return row.id

    def list_http_observations(self, program_id: int, url_id: int | None = None,
                               kind: str | None = None,
                               limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(HttpObservation).where(
                HttpObservation.program_id == program_id)
            if url_id is not None:
                stmt = stmt.where(HttpObservation.url_id == url_id)
            if kind:
                stmt = stmt.where(HttpObservation.kind == kind)
            rows = s.execute(stmt.order_by(HttpObservation.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "url_id": r.url_id,
                     "kind": r.kind, "key": r.key, "value": r.value,
                     "severity": r.severity, "rule_id": r.rule_id,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def record_http_baseline(self, program_id: int, url_id: int, status: int,
                             headers_hash: str = "", body_hash: str = "",
                             content_length: int = 0) -> int:
        with self.session() as s:
            row = HttpBaseline(program_id=program_id, url_id=url_id,
                               status=int(status or 0),
                               headers_hash=(headers_hash or "")[:128],
                               body_hash=(body_hash or "")[:128],
                               content_length=int(content_length or 0))
            s.add(row)
            s.commit()
            return row.id

    def get_http_baseline(self, program_id: int, baseline_id: int) -> dict | None:
        with self.session() as s:
            row = s.get(HttpBaseline, baseline_id)
            if row is None or row.program_id != program_id:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "url_id": row.url_id, "status": row.status,
                    "headers_hash": row.headers_hash, "body_hash": row.body_hash,
                    "content_length": row.content_length,
                    "created_at": row.created_at}

    def list_http_baselines(self, program_id: int, url_id: int | None = None,
                            limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(HttpBaseline).where(
                HttpBaseline.program_id == program_id)
            if url_id is not None:
                stmt = stmt.where(HttpBaseline.url_id == url_id)
            rows = s.execute(stmt.order_by(HttpBaseline.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "url_id": r.url_id,
                     "status": r.status, "headers_hash": r.headers_hash,
                     "body_hash": r.body_hash,
                     "content_length": r.content_length,
                     "created_at": r.created_at} for r in rows]

    def record_http_diff(self, program_id: int, baseline_id: int,
                         current_id: int, changed_fields: list | None = None) -> int:
        with self.session() as s:
            row = HttpDiff(program_id=program_id, baseline_id=baseline_id,
                           current_id=current_id,
                           changed_fields=json.dumps(changed_fields or []))
            s.add(row)
            s.commit()
            return row.id

    def list_http_diffs(self, program_id: int, baseline_id: int | None = None,
                        limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(HttpDiff).where(HttpDiff.program_id == program_id)
            if baseline_id is not None:
                stmt = stmt.where(HttpDiff.baseline_id == baseline_id)
            rows = s.execute(stmt.order_by(HttpDiff.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "baseline_id": r.baseline_id, "current_id": r.current_id,
                     "changed_fields": json.loads(r.changed_fields or "[]"),
                     "created_at": r.created_at} for r in rows]

    def add_endpoint(self, program_id: int, method: str, path: str,
                     params: list | None = None, auth: str = "unknown",
                     response_types: list | None = None,
                     source: str = "crawler",
                     web_url_id: int | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(Endpoint).where(
                Endpoint.program_id == program_id,
                Endpoint.method == method,
                Endpoint.path == path,
                Endpoint.source == source)).scalar_one_or_none()
            if row is None:
                row = Endpoint(program_id=program_id, method=method, path=path,
                               source=source, web_url_id=web_url_id)
                s.add(row)
            row.params = json.dumps(params or [])
            row.auth = auth
            row.response_types = json.dumps(response_types or [])
            s.commit()
            return row.id

    def list_endpoints(self, program_id: int, limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Endpoint).where(
                Endpoint.program_id == program_id)
                .order_by(Endpoint.id.desc()).limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "web_url_id": r.web_url_id, "method": r.method,
                     "path": r.path, "params": json.loads(r.params or "[]"),
                     "auth": r.auth,
                     "response_types": json.loads(r.response_types or "[]"),
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def add_parameter(self, program_id: int, name: str,
                      location: str = "query", value_sample: str = "",
                      source: str = "crawler",
                      web_url_id: int | None = None,
                      crawl_url_id: int | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(Parameter).where(
                Parameter.program_id == program_id,
                Parameter.web_url_id == web_url_id,
                Parameter.name == name,
                Parameter.location == location)).scalar_one_or_none()
            if row is None:
                row = Parameter(program_id=program_id, name=name,
                                location=location, source=source,
                                web_url_id=web_url_id,
                                crawl_url_id=crawl_url_id)
                s.add(row)
            row.value_sample = (value_sample or "")[:200]
            row.crawl_url_id = crawl_url_id
            s.commit()
            return row.id

    def list_parameters(self, program_id: int, limit: int = 1000) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Parameter).where(
                Parameter.program_id == program_id)
                .order_by(Parameter.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "web_url_id": r.web_url_id, "crawl_url_id": r.crawl_url_id,
                     "name": r.name, "location": r.location,
                     "value_sample": r.value_sample, "source": r.source,
                     "created_at": r.created_at} for r in rows]

    def record_parameter_intel(self, program_id: int, name: str,
                               location: str = "query", endpoint: str = "",
                               method: str = "GET", datatype: str = "unknown",
                               risk: str = "low", category: str = "other",
                               source: str = "crawler", value_sample: str = "",
                               web_url_id: int | None = None,
                               crawl_url_id: int | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(ParameterIntel).where(
                ParameterIntel.program_id == program_id,
                ParameterIntel.endpoint == endpoint,
                ParameterIntel.name == name,
                ParameterIntel.location == location)).scalar_one_or_none()
            if row is None:
                row = ParameterIntel(
                    program_id=program_id, name=name, location=location,
                    endpoint=endpoint, method=method, datatype=datatype,
                    risk=risk, category=category, source=source,
                    web_url_id=web_url_id, crawl_url_id=crawl_url_id)
                s.add(row)
            else:
                row.method = method or row.method
                row.datatype = datatype or row.datatype
                row.risk = risk or row.risk
                row.category = category or row.category
                row.source = source or row.source
                row.web_url_id = web_url_id
                row.crawl_url_id = crawl_url_id
            row.value_sample = (value_sample or "")[:200]
            row.last_seen = _now()
            s.commit()
            return row.id

    def list_parameter_intel(self, program_id: int, risk: str | None = None,
                             location: str | None = None,
                             category: str | None = None,
                             limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(ParameterIntel).where(
                ParameterIntel.program_id == program_id)
            if risk:
                stmt = stmt.where(ParameterIntel.risk == risk)
            if location:
                stmt = stmt.where(ParameterIntel.location == location)
            if category:
                stmt = stmt.where(ParameterIntel.category == category)
            rows = s.execute(stmt.order_by(ParameterIntel.id.desc())
                             .limit(limit)).scalars().all()
            return [self._parameter_intel_row(r) for r in rows]

    @staticmethod
    def _parameter_intel_row(r: ParameterIntel) -> dict:
        return {"id": r.id, "program_id": r.program_id, "name": r.name,
                "location": r.location, "endpoint": r.endpoint,
                "method": r.method, "datatype": r.datatype, "risk": r.risk,
                "category": r.category, "source": r.source,
                "value_sample": r.value_sample, "first_seen": r.first_seen,
                "last_seen": r.last_seen, "web_url_id": r.web_url_id,
                "crawl_url_id": r.crawl_url_id}

    def parameter_intel_stats(self, program_id: int) -> dict:
        with self.session() as s:
            rows = s.execute(select(ParameterIntel).where(
                ParameterIntel.program_id == program_id)).scalars().all()
        by_risk: dict[str, int] = {}
        by_category: dict[str, int] = {}
        by_location: dict[str, int] = {}
        endpoints: set[str] = set()
        for r in rows:
            by_risk[r.risk] = by_risk.get(r.risk, 0) + 1
            by_category[r.category] = by_category.get(r.category, 0) + 1
            by_location[r.location] = by_location.get(r.location, 0) + 1
            if r.endpoint:
                endpoints.add(r.endpoint)
        return {"total": len(rows), "by_risk": by_risk,
                "by_category": by_category, "by_location": by_location,
                "endpoints": len(endpoints)}

    def crawler_stats(self, program_id: int) -> dict:
        tech_count = len(self.list_tech_hits(program_id, limit=10000))
        with self.session() as s:
            return {
                "jobs": s.execute(select(func.count()).select_from(CrawlJob)
                                  .where(CrawlJob.program_id == program_id)).scalar_one(),
                "urls": s.execute(select(func.count()).select_from(WebUrl)
                                  .where(WebUrl.program_id == program_id)).scalar_one(),
                "params": s.execute(select(func.count()).select_from(Parameter)
                                    .where(Parameter.program_id == program_id)).scalar_one(),
                "endpoints": s.execute(select(func.count()).select_from(Endpoint)
                                       .where(Endpoint.program_id == program_id)).scalar_one(),
                "javascript": s.execute(select(func.count()).select_from(JsFile)
                                        .where(JsFile.program_id == program_id)).scalar_one(),
                "technologies": tech_count,
            }

    def purge_crawl_data(self, retention_days: int,
                         program_id: int | None = None) -> dict:
        if retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        cutoff = datetime.fromtimestamp(
            datetime.now(UTC).timestamp() - retention_days * 86400,
            UTC).isoformat()
        removed = {"jobs": 0, "urls": 0, "params": 0, "endpoints": 0}
        with self.session() as s:
            stmt = select(CrawlJob).where(CrawlJob.created_at < cutoff)
            if program_id is not None:
                stmt = stmt.where(CrawlJob.program_id == program_id)
            jobs = s.execute(stmt).scalars().all()
            job_ids = [j.id for j in jobs]
            if job_ids:
                url_ids = list(s.execute(select(CrawlUrl.id).where(
                    CrawlUrl.job_id.in_(job_ids))).scalars().all())
                if url_ids:
                    s.execute(delete(CrawlParam).where(
                        CrawlParam.url_id.in_(url_ids)))
                    s.execute(delete(CrawlForm).where(
                        CrawlForm.url_id.in_(url_ids)))
                    removed["params"] += len(url_ids)
                s.execute(delete(CrawlUrl).where(CrawlUrl.job_id.in_(job_ids)))
                for j in jobs:
                    s.delete(j)
                removed["jobs"] = len(job_ids)
                removed["urls"] = len(url_ids)
            ep_stmt = select(Endpoint).where(Endpoint.created_at < cutoff)
            pr_stmt = select(Parameter).where(Parameter.created_at < cutoff)
            if program_id is not None:
                ep_stmt = ep_stmt.where(Endpoint.program_id == program_id)
                pr_stmt = pr_stmt.where(Parameter.program_id == program_id)
            endpoints = s.execute(ep_stmt).scalars().all()
            params = s.execute(pr_stmt).scalars().all()
            for row in endpoints:
                s.delete(row)
            for row in params:
                s.delete(row)
            removed["endpoints"] = len(endpoints) + len(params)
            s.commit()
        return removed

    def put_crawl_session(self, program_id: int, name: str,
                          cookies_encrypted: str,
                          storage_state_encrypted: str = "") -> int:
        with self.session() as s:
            row = s.execute(select(CrawlSession).where(
                CrawlSession.program_id == program_id,
                CrawlSession.name == name)).scalar_one_or_none()
            if row is None:
                row = CrawlSession(program_id=program_id, name=name)
                s.add(row)
            row.cookies_encrypted = cookies_encrypted
            row.storage_state_encrypted = storage_state_encrypted
            row.updated_at = _now()
            s.commit()
            return row.id

    def get_crawl_session(self, program_id: int, name: str) -> dict | None:
        with self.session() as s:
            row = s.execute(select(CrawlSession).where(
                CrawlSession.program_id == program_id,
                CrawlSession.name == name)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "name": row.name,
                    "cookies_encrypted": row.cookies_encrypted,
                    "storage_state_encrypted": row.storage_state_encrypted,
                    "created_at": row.created_at,
                    "updated_at": row.updated_at}

    def list_crawl_sessions(self, program_id: int,
                            limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(CrawlSession).where(
                CrawlSession.program_id == program_id)
                .order_by(CrawlSession.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "created_at": r.created_at, "updated_at": r.updated_at}
                    for r in rows]

    def create_recon_source(self, program_id: int, kind: str, query: str,
                            status: str = "running") -> int:
        with self.session() as s:
            row = ReconSource(program_id=program_id, kind=kind, query=query,
                              status=status)
            s.add(row)
            s.commit()
            return row.id

    def finish_recon_source(self, source_id: int, status: str,
                            result_count: int, error: str = "") -> None:
        with self.session() as s:
            row = s.get(ReconSource, source_id)
            if row is None:
                return
            row.status = status
            row.result_count = result_count
            row.error = error
            row.finished_at = _now()
            s.commit()

    def record_recon_result(self, source_id: int, asset_value: str,
                            confidence: float = 0.5,
                            raw: dict | None = None,
                            asset_id: int | None = None) -> int:
        with self.session() as s:
            row = ReconResult(source_id=source_id, asset_value=asset_value,
                              confidence=confidence,
                              raw=json.dumps(raw or {}, default=str),
                              asset_id=asset_id)
            s.add(row)
            s.commit()
            return row.id

    def list_recon_sources(self, program_id: int,
                           limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ReconSource).where(
                ReconSource.program_id == program_id)
                .order_by(ReconSource.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "kind": r.kind,
                     "query": r.query, "result_count": r.result_count,
                     "status": r.status, "started_at": r.started_at,
                     "finished_at": r.finished_at, "error": r.error}
                    for r in rows]

    def list_recon_results(self, program_id: int,
                           source_id: int | None = None,
                           limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            stmt = select(ReconResult).join(ReconSource).where(
                ReconSource.program_id == program_id)
            if source_id is not None:
                stmt = stmt.where(ReconResult.source_id == source_id)
            rows = s.execute(stmt.order_by(ReconResult.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "source_id": r.source_id,
                      "asset_id": r.asset_id, "asset_value": r.asset_value,
                      "confidence": r.confidence,
                      "raw": json.loads(r.raw or "{}"),
                      "created_at": r.created_at} for r in rows]

    def record_ip_asset(self, program_id: int, ip: str, asn: str = "",
                        org: str = "", ports: list | None = None,
                        services: list | None = None,
                        source: str = "recon") -> int:
        with self.session() as s:
            row = s.execute(select(IpAsset).where(
                IpAsset.program_id == program_id,
                IpAsset.ip == ip)).scalar_one_or_none()
            if row is None:
                row = IpAsset(program_id=program_id, ip=ip)
                s.add(row)
            row.asn = asn or row.asn
            row.org = org or row.org
            row.ports = json.dumps(ports or [])
            row.services = json.dumps(services or [])
            row.source = source
            row.observed_at = _now()
            s.commit()
            return row.id

    def list_ip_assets(self, program_id: int,
                       limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(IpAsset).where(
                IpAsset.program_id == program_id)
                .order_by(IpAsset.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "ip": r.ip,
                     "asn": r.asn, "org": r.org,
                     "ports": json.loads(r.ports or "[]"),
                     "services": json.loads(r.services or "[]"),
                     "source": r.source, "observed_at": r.observed_at}
                    for r in rows]

    def record_tech_hit(self, program_id: int, asset_value: str,
                        technology: str, version: str = "",
                        source: str = "recon", confidence: float = 0.5,
                        asset_id: int | None = None) -> int:
        with self.session() as s:
            row = TechHit(asset_id=asset_id, asset_value=asset_value, name=technology,
                          version=version, method=source,
                          confidence=int(confidence * 100))
            s.add(row)
            # Keep the unified TechnologyStack projection in step: tech
            # hits are the crawl/recon writers, stacks are what the
            # Technologies module and reports read. Upsert here (same
            # transaction) so the two stores cannot drift.
            if technology and asset_value:
                pct = int(confidence * 100)
                stack = s.execute(select(TechnologyStack).where(
                    TechnologyStack.program_id == program_id,
                    TechnologyStack.asset_value == asset_value,
                    TechnologyStack.name == technology,
                    TechnologyStack.category == "framework")).scalar_one_or_none()
                if stack is None:
                    s.add(TechnologyStack(
                        program_id=program_id, asset_value=asset_value,
                        name=technology, category="framework",
                        version=version, method=source,
                        confidence=pct, source=source))
                else:
                    stack.version = version or stack.version
                    stack.method = source or stack.method
                    stack.confidence = pct or stack.confidence
                    stack.source = source
                    stack.last_seen = _now()
            s.commit()
            return row.id

    def list_tech_hits(self, program_id: int, asset_value: str | None = None,
                       limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            values = [t["value"] for t in self.list_targets(program_id)]
            stmt = select(TechHit)
            if asset_value:
                stmt = stmt.where(TechHit.asset_value == asset_value)
            elif values:
                stmt = stmt.where(TechHit.asset_value.in_(values))
            rows = s.execute(stmt.order_by(TechHit.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "asset_id": r.asset_id,
                      "asset_value": r.asset_value,
                     "technology": r.name, "version": r.version,
                     "source": r.method,
                     "confidence": r.confidence / 100.0}
                    for r in rows]

    def add_js_file(self, program_id: int, url: str, sha256: str, size: int,
                    source_map: str = "", endpoints: list | None = None,
                    secrets: list | None = None, libraries: list | None = None,
                    url_id: int | None = None, source_map_url: str = "",
                    source_map_data: dict | None = None,
                    body_encrypted: str = "",
                    parsed_at: str | None = None) -> int:
        with self.session() as s:
            row = JsFile(program_id=program_id, url=url, sha256=sha256, size=size,
                         source_map=source_map, url_id=url_id,
                         source_map_url=source_map_url,
                         source_map_data=json.dumps(source_map_data or {}, default=str),
                         endpoints=json.dumps(endpoints or []),
                         secrets=json.dumps(secrets or []),
                         libraries=json.dumps(libraries or []),
                         body_encrypted=body_encrypted,
                         parsed_at=parsed_at or _now())
            s.add(row)
            s.commit()
            return row.id

    def upsert_js_file(self, program_id: int, url: str, sha256: str, size: int,
                       source_map: str = "", endpoints: list | None = None,
                       secrets: list | None = None, libraries: list | None = None,
                       url_id: int | None = None, source_map_url: str = "",
                       source_map_data: dict | None = None,
                       body_encrypted: str = "",
                       parsed_at: str | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JsFile).where(
                JsFile.program_id == program_id,
                JsFile.url == url)).scalar_one_or_none()
            if row is None:
                row = JsFile(program_id=program_id, url=url)
                s.add(row)
            row.sha256 = sha256
            row.size = int(size or 0)
            row.source_map = source_map
            row.url_id = url_id
            row.source_map_url = source_map_url
            row.source_map_data = json.dumps(source_map_data or {}, default=str)
            row.endpoints = json.dumps(endpoints or [])
            row.secrets = json.dumps(secrets or [])
            row.libraries = json.dumps(libraries or [])
            row.body_encrypted = body_encrypted
            row.parsed_at = parsed_at or _now()
            s.commit()
            return row.id

    def get_js_file(self, program_id: int, js_file_id: int) -> dict | None:
        with self.session() as s:
            row = s.get(JsFile, js_file_id)
            if row is None or row.program_id != program_id:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "url_id": row.url_id, "url": row.url,
                    "sha256": row.sha256, "size": row.size,
                    "source_map": row.source_map,
                    "source_map_url": row.source_map_url,
                    "source_map_data": json.loads(row.source_map_data or "{}"),
                    "endpoints": json.loads(row.endpoints or "[]"),
                    "secrets": json.loads(row.secrets or "[]"),
                    "libraries": json.loads(row.libraries or "[]"),
                    "parsed_at": row.parsed_at, "created_at": row.created_at}

    def clear_js_file_facts(self, program_id: int, js_file_id: int) -> None:
        with self.session() as s:
            s.execute(delete(JsEndpoint).where(
                JsEndpoint.program_id == program_id,
                JsEndpoint.js_file_id == js_file_id))
            s.execute(delete(JsSecret).where(
                JsSecret.program_id == program_id,
                JsSecret.js_file_id == js_file_id))
            s.execute(delete(JsLibrary).where(
                JsLibrary.program_id == program_id,
                JsLibrary.js_file_id == js_file_id))
            s.execute(delete(JsDomFinding).where(
                JsDomFinding.program_id == program_id,
                JsDomFinding.js_file_id == js_file_id))
            s.commit()

    def list_js_files(self, program_id: int, limit: int = 500, offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(JsFile).where(JsFile.program_id == program_id)
                             .order_by(JsFile.id.desc()).limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "url_id": r.url_id,
                     "url": r.url, "sha256": r.sha256,
                     "size": r.size, "source_map": r.source_map,
                     "source_map_url": r.source_map_url,
                     "source_map_data": json.loads(r.source_map_data or "{}"),
                     "endpoints": json.loads(r.endpoints or "[]"),
                     "secrets": json.loads(r.secrets or "[]"),
                     "libraries": json.loads(r.libraries or "[]"),
                     "parsed_at": r.parsed_at, "created_at": r.created_at}
                    for r in rows]

    def record_js_endpoint(self, program_id: int, js_file_id: int, method: str,
                           url: str, params: list | None = None,
                           line: int = 0, confidence: float = 0.5,
                           evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JsEndpoint).where(
                JsEndpoint.js_file_id == js_file_id,
                JsEndpoint.method == method,
                JsEndpoint.url == url,
                JsEndpoint.line == int(line or 0))).scalar_one_or_none()
            if row is None:
                row = JsEndpoint(program_id=program_id, js_file_id=js_file_id,
                                 method=method, url=url, line=int(line or 0))
                s.add(row)
            row.params = json.dumps(params or [])
            row.confidence = float(confidence)
            row.evidence = json.dumps(evidence or {}, default=str)[:20000]
            s.commit()
            return row.id

    def list_js_endpoints(self, program_id: int, js_file_id: int | None = None,
                          limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(JsEndpoint).where(JsEndpoint.program_id == program_id)
            if js_file_id is not None:
                stmt = stmt.where(JsEndpoint.js_file_id == js_file_id)
            rows = s.execute(stmt.order_by(JsEndpoint.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "js_file_id": r.js_file_id, "method": r.method,
                     "url": r.url, "params": json.loads(r.params or "[]"),
                     "line": r.line, "confidence": r.confidence,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def record_js_secret(self, program_id: int, js_file_id: int, kind: str,
                         value_hash: str, redacted_preview: str = "",
                         entropy: float = 0.0, line: int = 0,
                         confidence: float = 0.5,
                         evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JsSecret).where(
                JsSecret.js_file_id == js_file_id,
                JsSecret.kind == kind,
                JsSecret.value_hash == value_hash,
                JsSecret.line == int(line or 0))).scalar_one_or_none()
            if row is None:
                row = JsSecret(program_id=program_id, js_file_id=js_file_id,
                               kind=kind, value_hash=value_hash,
                               line=int(line or 0))
                s.add(row)
            row.redacted_preview = (redacted_preview or "")[:200]
            row.entropy = float(entropy)
            row.confidence = float(confidence)
            row.evidence = json.dumps(evidence or {}, default=str)[:20000]
            s.commit()
            return row.id

    def list_js_secrets(self, program_id: int, js_file_id: int | None = None,
                        kind: str | None = None,
                        limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(JsSecret).where(JsSecret.program_id == program_id)
            if js_file_id is not None:
                stmt = stmt.where(JsSecret.js_file_id == js_file_id)
            if kind:
                stmt = stmt.where(JsSecret.kind == kind)
            rows = s.execute(stmt.order_by(JsSecret.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "js_file_id": r.js_file_id, "kind": r.kind,
                     "value_hash": r.value_hash,
                     "redacted_preview": r.redacted_preview,
                     "entropy": r.entropy, "line": r.line,
                     "confidence": r.confidence,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def record_js_library(self, program_id: int, js_file_id: int, name: str,
                          version: str = "", source: str = "source",
                          evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JsLibrary).where(
                JsLibrary.js_file_id == js_file_id,
                JsLibrary.name == name,
                JsLibrary.version == (version or ""),
                JsLibrary.source == source)).scalar_one_or_none()
            if row is None:
                row = JsLibrary(program_id=program_id, js_file_id=js_file_id,
                                name=name, version=version or "", source=source)
                s.add(row)
            row.evidence = json.dumps(evidence or {}, default=str)[:20000]
            s.commit()
            return row.id

    def list_js_libraries(self, program_id: int, js_file_id: int | None = None,
                          limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(JsLibrary).where(JsLibrary.program_id == program_id)
            if js_file_id is not None:
                stmt = stmt.where(JsLibrary.js_file_id == js_file_id)
            rows = s.execute(stmt.order_by(JsLibrary.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "js_file_id": r.js_file_id, "name": r.name,
                     "version": r.version, "source": r.source,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def record_js_dom_finding(self, program_id: int, js_file_id: int,
                              type: str, name: str, vector: str = "",
                              line: int = 0,
                              evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JsDomFinding).where(
                JsDomFinding.js_file_id == js_file_id,
                JsDomFinding.type == type,
                JsDomFinding.name == name,
                JsDomFinding.line == int(line or 0))).scalar_one_or_none()
            if row is None:
                row = JsDomFinding(program_id=program_id, js_file_id=js_file_id,
                                   type=type, name=name,
                                   line=int(line or 0))
                s.add(row)
            row.vector = vector or ""
            row.evidence = json.dumps(evidence or {}, default=str)[:20000]
            s.commit()
            return row.id

    def list_js_dom_findings(self, program_id: int,
                             js_file_id: int | None = None,
                             type: str | None = None,
                             limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(JsDomFinding).where(
                JsDomFinding.program_id == program_id)
            if js_file_id is not None:
                stmt = stmt.where(JsDomFinding.js_file_id == js_file_id)
            if type:
                stmt = stmt.where(JsDomFinding.type == type)
            rows = s.execute(stmt.order_by(JsDomFinding.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "js_file_id": r.js_file_id, "type": r.type,
                     "name": r.name, "vector": r.vector, "line": r.line,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def add_api_spec(self, program_id: int, format: str, source: str,
                         content_hash: str) -> int:
        with self.session() as s:
            row = s.execute(select(ApiSpec).where(
                ApiSpec.program_id == program_id,
                ApiSpec.source == source,
                ApiSpec.content_hash == content_hash)).scalar_one_or_none()
            if row is not None:
                return row.id
            row = ApiSpec(program_id=program_id, format=format,
                          source=source, content_hash=content_hash)
            s.add(row)
            s.commit()
            return row.id

    def list_api_specs(self, program_id: int, limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ApiSpec)
                             .where(ApiSpec.program_id == program_id)
                             .order_by(ApiSpec.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "format": r.format, "source": r.source,
                     "content_hash": r.content_hash,
                     "imported_at": r.imported_at} for r in rows]

    def get_api_spec(self, program_id: int, spec_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(ApiSpec).where(
                ApiSpec.program_id == program_id,
                ApiSpec.id == spec_id)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "format": row.format, "source": row.source,
                    "content_hash": row.content_hash,
                    "imported_at": row.imported_at}

    def add_api_endpoint(self, program_id: int, method: str, path: str,
                         params: list | None = None, auth: str = "unknown",
                         response_types: list | None = None,
                         source: str = "crawl", spec_id: int | None = None,
                         auth_type: str | None = None,
                         responses: list | None = None) -> int:
        with self.session() as s:
            row = ApiEndpoint(program_id=program_id, spec_id=spec_id,
                              method=method, path=path,
                              params=json.dumps(params or []),
                              auth=auth,
                              auth_type=auth_type or auth,
                              response_types=json.dumps(response_types or []),
                              responses=json.dumps(responses or []),
                              source=source)
            s.add(row)
            s.commit()
            return row.id

    def list_api_endpoints(self, program_id: int, limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ApiEndpoint)
                             .where(ApiEndpoint.program_id == program_id)
                             .order_by(ApiEndpoint.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "spec_id": r.spec_id, "method": r.method, "path": r.path,
                     "params": json.loads(r.params or "[]"), "auth": r.auth,
                     "auth_type": r.auth_type or r.auth,
                     "response_types": json.loads(r.response_types or "[]"),
                     "responses": json.loads(r.responses or "[]"),
                     "source": r.source, "created_at": r.created_at}
                    for r in rows]

    def get_api_endpoint(self, program_id: int,
                         endpoint_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(ApiEndpoint).where(
                ApiEndpoint.program_id == program_id,
                ApiEndpoint.id == endpoint_id)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "spec_id": row.spec_id, "method": row.method,
                    "path": row.path,
                    "params": json.loads(row.params or "[]"),
                    "auth": row.auth,
                    "auth_type": row.auth_type or row.auth,
                    "response_types": json.loads(row.response_types or "[]"),
                    "responses": json.loads(row.responses or "[]"),
                    "source": row.source, "created_at": row.created_at}

    def add_api_graphql(self, endpoint_id: int, schema_hash: str,
                        types: list | None = None,
                        queries: list | None = None) -> int:
        with self.session() as s:
            row = ApiGraphQL(endpoint_id=endpoint_id, schema_hash=schema_hash,
                             types=json.dumps(types or []),
                             queries=json.dumps(queries or []))
            s.add(row)
            s.commit()
            return row.id

    def list_api_graphql(self, program_id: int, limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ApiGraphQL)
                             .join(ApiEndpoint,
                                   ApiEndpoint.id == ApiGraphQL.endpoint_id)
                             .where(ApiEndpoint.program_id == program_id)
                             .order_by(ApiGraphQL.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "endpoint_id": r.endpoint_id,
                     "schema_hash": r.schema_hash,
                     "types": json.loads(r.types or "[]"),
                     "queries": json.loads(r.queries or "[]"),
                     "created_at": r.created_at} for r in rows]

    def record_api_test(self, program_id: int, endpoint_id: int, kind: str,
                        status: str, evidence: dict | None = None) -> int:
        with self.session() as s:
            row = ApiTest(program_id=program_id, endpoint_id=endpoint_id,
                          kind=kind, status=status,
                          evidence=json.dumps(evidence or {}, default=str))
            s.add(row)
            s.commit()
            return row.id

    def list_api_tests(self, program_id: int, endpoint_id: int | None = None,
                       kind: str | None = None,
                       limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(ApiTest).where(ApiTest.program_id == program_id)
            if endpoint_id is not None:
                stmt = stmt.where(ApiTest.endpoint_id == endpoint_id)
            if kind:
                stmt = stmt.where(ApiTest.kind == kind)
            rows = s.execute(stmt.order_by(ApiTest.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "endpoint_id": r.endpoint_id, "kind": r.kind,
                     "status": r.status,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def clear_api_spec_endpoints(self, program_id: int, spec_id: int) -> int:
        with self.session() as s:
            endpoints = s.execute(select(ApiEndpoint).where(
                ApiEndpoint.program_id == program_id,
                ApiEndpoint.spec_id == spec_id)).scalars().all()
            ids = [row.id for row in endpoints]
            if ids:
                s.execute(delete(ApiTest).where(
                    ApiTest.endpoint_id.in_(ids)))
                s.execute(delete(ApiGraphQL).where(
                    ApiGraphQL.endpoint_id.in_(ids)))
                for row in endpoints:
                    s.delete(row)
                s.commit()
            return len(ids)

    def add_auth_profile(self, program_id: int, name: str, role: str,
                         user_ref: str, cookies_encrypted: str,
                         storage_state_encrypted: str = "",
                         scopes: list | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(AuthProfile).where(
                AuthProfile.program_id == program_id,
                AuthProfile.name == name)).scalar_one_or_none()
            if row is None:
                row = AuthProfile(program_id=program_id, name=name)
                s.add(row)
            row.role = role
            row.user_ref = user_ref
            row.cookies_encrypted = cookies_encrypted
            row.storage_state_encrypted = storage_state_encrypted
            row.scopes = json.dumps(scopes or [])
            s.commit()
            return row.id

    def list_auth_profiles(self, program_id: int,
                           limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(AuthProfile)
                             .where(AuthProfile.program_id == program_id)
                             .order_by(AuthProfile.id)
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "role": r.role, "user_ref": r.user_ref,
                     "scopes": json.loads(r.scopes or "[]"),
                     "has_cookies": bool(r.cookies_encrypted),
                     "has_storage_state": bool(r.storage_state_encrypted),
                     "created_at": r.created_at} for r in rows]

    def get_auth_profile(self, program_id: int,
                         profile_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(AuthProfile).where(
                AuthProfile.program_id == program_id,
                AuthProfile.id == profile_id)).scalar_one_or_none()
            if row is None:
                return None
            return self._auth_profile_row(row)

    def get_auth_profile_by_name(self, program_id: int,
                                 name: str) -> dict | None:
        with self.session() as s:
            row = s.execute(select(AuthProfile).where(
                AuthProfile.program_id == program_id,
                AuthProfile.name == name)).scalar_one_or_none()
            if row is None:
                return None
            return self._auth_profile_row(row)

    @staticmethod
    def _auth_profile_row(row: AuthProfile) -> dict:
        return {"id": row.id, "program_id": row.program_id, "name": row.name,
                "role": row.role, "user_ref": row.user_ref,
                "cookies_encrypted": row.cookies_encrypted,
                "storage_state_encrypted": row.storage_state_encrypted,
                "scopes": json.loads(row.scopes or "[]"),
                "created_at": row.created_at}

    def record_access_test(self, program_id: int, endpoint_id: int, kind: str,
                           status: str, evidence: dict | None = None) -> int:
        with self.session() as s:
            row = AccessTest(program_id=program_id, endpoint_id=endpoint_id,
                             kind=kind, status=status,
                             evidence=json.dumps(evidence or {}, default=str))
            s.add(row)
            s.commit()
            return row.id

    def list_access_tests(self, program_id: int, endpoint_id: int | None = None,
                          kind: str | None = None,
                          limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(AccessTest).where(AccessTest.program_id == program_id)
            if endpoint_id is not None:
                stmt = stmt.where(AccessTest.endpoint_id == endpoint_id)
            if kind:
                stmt = stmt.where(AccessTest.kind == kind)
            rows = s.execute(stmt.order_by(AccessTest.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "endpoint_id": r.endpoint_id, "kind": r.kind,
                     "status": r.status,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def mark_access_test_promoted(self, test_id: int,
                                  finding_id: int) -> None:
        """Record that an access test was promoted into a finding.

        Stores the finding reference inside the test's evidence JSON and
        marks the row as promoted so repeat promotions are idempotent.
        """
        with self.session() as s:
            row = s.get(AccessTest, test_id)
            if row is None:
                return
            evidence = json.loads(row.evidence or "{}")
            evidence["promoted_finding_id"] = finding_id
            row.evidence = json.dumps(evidence, default=str)
            row.status = "promoted"
            s.commit()

    def upsert_permission_map(self, program_id: int, endpoint_id: int,
                              role: str, method: str, allowed: bool,
                              status: str = "unknown",
                              evidence: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(PermissionMap).where(
                PermissionMap.program_id == program_id,
                PermissionMap.endpoint_id == endpoint_id,
                PermissionMap.role == role,
                PermissionMap.method == method)).scalar_one_or_none()
            if row is None:
                row = PermissionMap(program_id=program_id,
                                    endpoint_id=endpoint_id, role=role,
                                    method=method)
                s.add(row)
            row.allowed = bool(allowed)
            row.status = status
            row.evidence = json.dumps(evidence or {}, default=str)
            s.commit()
            return row.id

    def list_permission_map(self, program_id: int,
                            endpoint_id: int | None = None,
                            role: str | None = None,
                            limit: int = 1000) -> list[dict]:
        with self.session() as s:
            stmt = select(PermissionMap).where(
                PermissionMap.program_id == program_id)
            if endpoint_id is not None:
                stmt = stmt.where(PermissionMap.endpoint_id == endpoint_id)
            if role:
                stmt = stmt.where(PermissionMap.role == role)
            rows = s.execute(stmt.order_by(PermissionMap.endpoint_id,
                                           PermissionMap.role)
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "endpoint_id": r.endpoint_id, "role": r.role,
                     "method": r.method, "allowed": r.allowed,
                     "status": r.status,
                     "evidence": json.loads(r.evidence or "{}"),
                     "created_at": r.created_at} for r in rows]

    def clear_permission_map(self, program_id: int) -> int:
        with self.session() as s:
            rows = s.execute(select(PermissionMap).where(
                PermissionMap.program_id == program_id)).scalars().all()
            for row in rows:
                s.delete(row)
            s.commit()
            return len(rows)

    def record_auth_flow(self, program_id: int, kind: str, url: str,
                         steps: list | None = None) -> int:
        with self.session() as s:
            row = AuthFlow(program_id=program_id, kind=kind, url=url,
                           steps=json.dumps(steps or [], default=str)[:200000])
            s.add(row)
            s.commit()
            return row.id

    def list_auth_flows(self, program_id: int, kind: str | None = None,
                        limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(AuthFlow).where(AuthFlow.program_id == program_id)
            if kind:
                stmt = stmt.where(AuthFlow.kind == kind)
            rows = s.execute(stmt.order_by(AuthFlow.id.desc())
                             .limit(limit)).scalars().all()
            return [self._auth_flow_row(r) for r in rows]

    def get_auth_flow(self, program_id: int, flow_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(AuthFlow).where(
                AuthFlow.program_id == program_id,
                AuthFlow.id == flow_id)).scalar_one_or_none()
            return self._auth_flow_row(row) if row else None

    @staticmethod
    def _auth_flow_row(row: AuthFlow) -> dict:
        return {"id": row.id, "program_id": row.program_id, "kind": row.kind,
                "url": row.url,
                "steps": json.loads(row.steps or "[]"),
                "observed_at": row.observed_at}

    def record_auth_observation(self, program_id: int, flow_id: int,
                                rule: str, severity: str,
                                evidence: dict | None = None) -> int:
        with self.session() as s:
            row = AuthObservation(
                program_id=program_id, flow_id=flow_id, rule=rule,
                severity=severity,
                evidence=json.dumps(evidence or {}, default=str)[:20000])
            s.add(row)
            s.commit()
            return row.id

    def list_auth_observations(self, program_id: int,
                               flow_id: int | None = None,
                               rule: str | None = None,
                               limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(AuthObservation).where(
                AuthObservation.program_id == program_id)
            if flow_id is not None:
                stmt = stmt.where(AuthObservation.flow_id == flow_id)
            if rule:
                stmt = stmt.where(AuthObservation.rule == rule)
            rows = s.execute(stmt.order_by(AuthObservation.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                      "flow_id": r.flow_id, "rule": r.rule,
                      "severity": r.severity,
                      "evidence": json.loads(r.evidence or "{}"),
                      "created_at": r.created_at} for r in rows]

    def add_robust_auth_profile(self, program_id: int, name: str,
                                 auth_type: str = "form",
                                 login_url: str = "",
                                 username: str = "",
                                 password: str = "",
                                 headers: dict | None = None,
                                 cookies: dict | None = None,
                                 token_selector: str = "",
                                 refresh_url: str = "",
                                 refresh_method: str = "POST",
                                 refresh_body: dict | None = None,
                                 mfa_config: dict | None = None,
                                 session_ttl: int = 3600,
                                 auto_refresh: bool = True,
                                 verify_url: str = "",
                                 verify_selector: str = "",
                                 metadata: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(ScanAuthProfile).where(
                ScanAuthProfile.program_id == program_id,
                ScanAuthProfile.name == name)).scalar_one_or_none()
            if row is None:
                row = ScanAuthProfile(program_id=program_id, name=name)
                s.add(row)
            row.auth_type = auth_type
            row.login_url = login_url
            row.username = username
            row.password = password
            row.headers = json.dumps(headers or {})
            row.cookies = json.dumps(cookies or {})
            row.token_selector = token_selector
            row.refresh_url = refresh_url
            row.refresh_method = refresh_method
            row.refresh_body = json.dumps(refresh_body or {})
            row.mfa_config = json.dumps(mfa_config or {})
            row.session_ttl = session_ttl
            row.auto_refresh = auto_refresh
            row.verify_url = verify_url
            row.verify_selector = verify_selector
            row.extra_data = json.dumps(metadata or {})
            row.updated_at = _now()
            s.commit()
            return row.id

    def list_robust_auth_profiles(self, program_id: int,
                                  limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ScanAuthProfile).where(
                ScanAuthProfile.program_id == program_id)
                .order_by(ScanAuthProfile.id).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "auth_type": r.auth_type, "login_url": r.login_url,
                     "username": r.username, "has_password": bool(r.password),
                     "headers": json.loads(r.headers or "{}"),
                     "cookies": json.loads(r.cookies or "{}"),
                     "token_selector": r.token_selector,
                     "refresh_url": r.refresh_url,
                     "refresh_method": r.refresh_method,
                     "refresh_body": json.loads(r.refresh_body or "{}"),
                     "mfa_config": json.loads(r.mfa_config or "{}"),
                     "session_ttl": r.session_ttl,
                     "auto_refresh": r.auto_refresh,
                     "verify_url": r.verify_url,
                     "verify_selector": r.verify_selector,
                     "metadata": json.loads(r.extra_data or "{}"),
                     "created_at": r.created_at, "updated_at": r.updated_at} for r in rows]

    def get_robust_auth_profile(self, program_id: int,
                                profile_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(ScanAuthProfile).where(
                ScanAuthProfile.program_id == program_id,
                ScanAuthProfile.id == profile_id)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id, "name": row.name,
                    "auth_type": row.auth_type, "login_url": row.login_url,
                    "username": row.username, "password": row.password,
                    "headers": json.loads(row.headers or "{}"),
                    "cookies": json.loads(row.cookies or "{}"),
                    "token_selector": row.token_selector,
                    "refresh_url": row.refresh_url,
                    "refresh_method": row.refresh_method,
                    "refresh_body": json.loads(row.refresh_body or "{}"),
                    "mfa_config": json.loads(row.mfa_config or "{}"),
                    "session_ttl": row.session_ttl,
                    "auto_refresh": row.auto_refresh,
                    "verify_url": row.verify_url,
                    "verify_selector": row.verify_selector,
                    "metadata": json.loads(row.extra_data or "{}"),
                    "created_at": row.created_at, "updated_at": row.updated_at}

    def get_robust_auth_profile_by_name(self, program_id: int,
                                        name: str) -> dict | None:
        with self.session() as s:
            row = s.execute(select(ScanAuthProfile).where(
                ScanAuthProfile.program_id == program_id,
                ScanAuthProfile.name == name)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "program_id": row.program_id, "name": row.name,
                    "auth_type": row.auth_type, "login_url": row.login_url,
                    "username": row.username, "password": row.password,
                    "headers": json.loads(row.headers or "{}"),
                    "cookies": json.loads(row.cookies or "{}"),
                    "token_selector": row.token_selector,
                    "refresh_url": row.refresh_url,
                    "refresh_method": row.refresh_method,
                    "refresh_body": json.loads(row.refresh_body or "{}"),
                    "mfa_config": json.loads(row.mfa_config or "{}"),
                    "session_ttl": row.session_ttl,
                    "auto_refresh": row.auto_refresh,
                    "verify_url": row.verify_url,
                    "verify_selector": row.verify_selector,
                    "metadata": json.loads(row.extra_data or "{}"),
                    "created_at": row.created_at, "updated_at": row.updated_at}

    def delete_robust_auth_profile(self, program_id: int, profile_id: int) -> bool:
        with self.session() as s:
            row = s.execute(select(ScanAuthProfile).where(
                ScanAuthProfile.program_id == program_id,
                ScanAuthProfile.id == profile_id)).scalar_one_or_none()
            if row is None:
                return False
            s.delete(row)
            s.commit()
            return True

    def save_session_state(self, profile_id: int,
                           cookies: dict | None = None,
                           headers: dict | None = None,
                           tokens: dict | None = None,
                           expires_at: str | None = None,
                           is_valid: bool = True,
                           metadata: dict | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(SessionState).where(
                SessionState.profile_id == profile_id)).scalar_one_or_none()
            if row is None:
                row = SessionState(profile_id=profile_id)
                s.add(row)
            row.cookies = json.dumps(cookies or {})
            row.headers = json.dumps(headers or {})
            row.tokens = json.dumps(tokens or {})
            row.expires_at = expires_at
            row.last_used = _now()
            row.is_valid = is_valid
            row.extra_data = json.dumps(metadata or {})
            s.commit()
            return row.id

    def get_session_state(self, profile_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(SessionState).where(
                SessionState.profile_id == profile_id)).scalar_one_or_none()
            if row is None:
                return None
            return {"id": row.id, "profile_id": row.profile_id,
                    "cookies": json.loads(row.cookies or "{}"),
                    "headers": json.loads(row.headers or "{}"),
                    "tokens": json.loads(row.tokens or "{}"),
                    "expires_at": row.expires_at,
                    "last_used": row.last_used,
                    "is_valid": row.is_valid,
                    "metadata": json.loads(row.extra_data or "{}")}

    def invalidate_session_state(self, profile_id: int) -> bool:
        with self.session() as s:
            row = s.execute(select(SessionState).where(
                SessionState.profile_id == profile_id)).scalar_one_or_none()
            if row is None:
                return False
            row.is_valid = False
            s.commit()
            return True

    def record_jwt_analysis(self, token_hash: str, alg: str,
                            claims: dict | None = None,
                            signature_verified: bool = False,
                            issues: list | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(JwtAnalysis).where(
                JwtAnalysis.token_hash == token_hash)).scalar_one_or_none()
            if row is None:
                row = JwtAnalysis(token_hash=token_hash)
                s.add(row)
            row.alg = alg
            row.claims = json.dumps(claims or {}, default=str)[:20000]
            row.signature_verified = bool(signature_verified)
            row.issues = json.dumps(issues or [], default=str)[:20000]
            s.commit()
            return row.id

    def list_jwt_analysis(self, limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(JwtAnalysis)
                             .order_by(JwtAnalysis.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "token_hash": r.token_hash, "alg": r.alg,
                     "claims": json.loads(r.claims or "{}"),
                     "signature_verified": r.signature_verified,
                     "issues": json.loads(r.issues or "[]"),
                     "created_at": r.created_at} for r in rows]

    def add_tech_signature(self, name: str, category: str, pattern: str,
                           version_pattern: str = "", risk: int = 0,
                           custom: bool = False) -> int:
        with self.session() as s:
            row = s.execute(select(TechSignature).where(
                TechSignature.name == name)).scalar_one_or_none()
            if row:
                row.category = category
                row.pattern = pattern
                row.version_pattern = version_pattern
                row.risk = risk
            else:
                row = TechSignature(name=name, category=category, pattern=pattern,
                                    version_pattern=version_pattern, risk=risk,
                                    custom=custom)
                s.add(row)
            s.commit()
            return row.id

    def list_tech_signatures(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(TechSignature)).scalars().all()
            return [{"name": r.name, "category": r.category,
                     "pattern": r.pattern, "version_pattern": r.version_pattern,
                     "risk": r.risk, "custom": r.custom} for r in rows]

    def list_findings(self, limit: int = 100, offset: int = 0,
                      severity: str | None = None, status: str | None = None,
                      service: str | None = None,
                      program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Finding)
            if severity:
                stmt = stmt.where(Finding.severity == severity)
            if status:
                stmt = stmt.where(Finding.status == status)
            if service:
                stmt = stmt.where(Finding.service == service)
            if program_id is not None:
                stmt = stmt.where(Finding.program_id == program_id)
            rows = s.execute(stmt.order_by(Finding.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": f.id, "scan_id": f.scan_id, "program_id": f.program_id,
                     "asset_id": f.asset_id, "title": f.title,
                     "class": f.vuln_class, "cvss": f.cvss, "cwe": f.cwe,
                     "duplicate_of": f.duplicate_of,
                     "subdomain": f.subdomain,
                     "service": f.service, "target": f.target, "status": f.status,
                     "workflow_status": f.workflow_status,
                     "severity": f.severity, "confidence": f.confidence,
                     "http_status": f.http_status, "evidence": f.evidence,
                     "assignee": f.assignee, "team": f.team,
                     "remediation": f.remediation, "due_at": f.due_at,
                     "sla_state": f.sla_state, "escalated": f.escalated,
                     "risk_accepted": f.risk_accepted,
                     "approved_by": f.approved_by, "fp_confirmed": f.fp_confirmed,
                     "created_at": f.created_at, "updated_at": f.updated_at}
                    for f in rows]

    def get_finding(self, finding_id: int) -> dict | None:
        with self.session() as s:
            f = s.get(Finding, finding_id)
            if not f:
                return None
            return {"id": f.id, "scan_id": f.scan_id, "program_id": f.program_id,
                    "asset_id": f.asset_id, "title": f.title,
                    "class": f.vuln_class, "cvss": f.cvss, "cwe": f.cwe,
                    "duplicate_of": f.duplicate_of,
                    "subdomain": f.subdomain, "service": f.service,
                    "target": f.target, "status": f.status,
                    "workflow_status": f.workflow_status,
                    "severity": f.severity, "confidence": f.confidence,
                    "http_status": f.http_status, "evidence": f.evidence,
                    "assignee": f.assignee, "team": f.team,
                    "remediation": f.remediation, "due_at": f.due_at,
                    "sla_state": f.sla_state, "escalated": f.escalated,
                    "risk_accepted": f.risk_accepted,
                    "approved_by": f.approved_by, "fp_confirmed": f.fp_confirmed,
                    "created_at": f.created_at, "updated_at": f.updated_at}

    def update_finding(self, finding_id: int, fields: dict,
                       actor: str = "gui") -> dict | None:
        allowed = {"status", "workflow_status", "severity", "assignee", "team",
                   "remediation", "due_at", "sla_state", "escalated",
                   "risk_accepted", "approved_by", "fp_confirmed"}
        with self.session() as s:
            f = s.get(Finding, finding_id)
            if not f:
                return None
            changed = []
            for key, value in fields.items():
                if key in allowed and value is not None:
                    setattr(f, key, value)
                    changed.append(key)
            if changed:
                f.updated_at = _now()
                s.add(FindingEvent(finding_id=finding_id, event="updated",
                                   detail="changed: " + ", ".join(changed),
                                   actor=actor, created_at=_now()))
            s.commit()
            return self.get_finding(finding_id)

    def add_finding_comment(self, finding_id: int, author: str, body: str,
                            internal: bool = True) -> int:
        with self.session() as s:
            row = FindingComment(finding_id=finding_id, author=author,
                                 body=body, internal=internal, created_at=_now())
            s.add(row)
            s.add(FindingEvent(finding_id=finding_id, event="comment",
                               detail=body[:500], actor=author, created_at=_now()))
            s.commit()
            return row.id

    # ---- finding management (spec 13) -------------------------------------

    def update_finding_fields(self, finding_id: int, fields: dict,
                              actor: str = "cli") -> dict | None:
        allowed = {"title", "vuln_class", "cvss", "cwe", "severity",
                   "duplicate_of", "asset_id", "status"}
        with self.session() as s:
            f = s.get(Finding, finding_id)
            if not f:
                return None
            changed = []
            for key, value in fields.items():
                if key in allowed and value is not None:
                    setattr(f, key, value)
                    changed.append(key)
            if changed:
                f.updated_at = _now()
                s.add(FindingEvent(finding_id=finding_id, event="updated",
                                   detail="changed: " + ", ".join(changed),
                                   actor=actor, created_at=_now()))
            s.commit()
            return self.get_finding(finding_id)

    def set_finding_duplicate(self, finding_id: int, duplicate_of: int,
                              actor: str = "cli") -> dict | None:
        with self.session() as s:
            f = s.get(Finding, finding_id)
            if not f:
                return None
            f.duplicate_of = int(duplicate_of)
            f.updated_at = _now()
            s.add(FindingEvent(finding_id=finding_id, event="dedupe",
                               detail=f"duplicate_of={duplicate_of}",
                               actor=actor, created_at=_now()))
            s.commit()
            return self.get_finding(finding_id)

    def link_finding_evidence(self, finding_id: int,
                              evidence_id: str) -> int:
        with self.session() as s:
            existing = s.execute(select(FindingEvidence).where(
                FindingEvidence.finding_id == finding_id,
                FindingEvidence.evidence_id == evidence_id
            )).scalar_one_or_none()
            if existing:
                return existing.id
            row = FindingEvidence(finding_id=finding_id,
                                  evidence_id=evidence_id)
            s.add(row)
            s.commit()
            return row.id

    def list_finding_evidence(self, finding_id: int,
                              limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(FindingEvidence).where(
                FindingEvidence.finding_id == finding_id)
                .order_by(FindingEvidence.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id,
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    def create_finding_from_candidate(self, program_id: int, candidate: dict,
                                      *, status: str = "new",
                                      evidence_id: str = "",
                                      actor: str = "system") -> int:
        scan_id = self.ensure_validation_scan(program_id)
        location = str(candidate.get("location") or "validation")
        with self.session() as s:
            finding = Finding(
                scan_id=scan_id, program_id=program_id,
                asset_id=candidate.get("asset_id"),
                title=str(candidate.get("title")
                          or f"{candidate.get('class', 'vuln')} at {location}"),
                vuln_class=str(candidate.get("class") or ""),
                subdomain=location, target=location, status=status,
                severity=str(candidate.get("severity") or "medium"),
                confidence=candidate.get("confidence"),
                evidence=(evidence_id or "")[:4000])
            s.add(finding)
            s.commit()
            fid = finding.id
        if evidence_id:
            self.link_finding_evidence(fid, evidence_id)
        self.add_finding_event(fid, "created", "from candidate",
                               actor=actor)
        return fid

    def add_finding_event(self, finding_id: int, event: str, detail: str,
                          actor: str = "system") -> int:
        with self.session() as s:
            row = FindingEvent(finding_id=finding_id, event=event,
                               detail=detail, actor=actor, created_at=_now())
            s.add(row)
            s.commit()
            return row.id

    def list_finding_events(self, finding_id: int,
                            limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(FindingEvent).where(
                FindingEvent.finding_id == finding_id)
                .order_by(FindingEvent.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id, "event": r.event,
                     "detail": r.detail, "actor": r.actor,
                     "created_at": r.created_at} for r in rows]

    # ---- evidence store (spec 14) -----------------------------------------

    def create_evidence(self, program_id: int, kind: str, path: str,
                        sha256: str, size: int, mime: str = "",
                        encrypted: bool = False, tags: list | None = None,
                        metadata: dict | None = None) -> int:
        with self.session() as s:
            row = Evidence(
                program_id=program_id, kind=kind, path=path, sha256=sha256,
                size=int(size), mime=mime or "application/octet-stream",
                encrypted=bool(encrypted),
                tags=json.dumps(tags or []),
                meta=json.dumps(metadata or {}, default=str)[:20000])
            s.add(row)
            s.commit()
            return row.id

    def get_evidence(self, evidence_id: int) -> dict | None:
        with self.session() as s:
            row = s.get(Evidence, evidence_id)
            if not row:
                return None
            return self._evidence_row(row)

    def list_evidence_records(self, program_id: int, kind: str | None = None,
                              tag: str | None = None,
                              finding_id: int | None = None,
                              limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(Evidence).where(Evidence.program_id == program_id)
            if kind:
                stmt = stmt.where(Evidence.kind == kind)
            if finding_id is not None:
                stmt = stmt.join(
                    EvidenceLink,
                    EvidenceLink.evidence_id == Evidence.id).where(
                    EvidenceLink.finding_id == finding_id)
            rows = s.execute(stmt.order_by(Evidence.id.desc())
                             .limit(limit)).scalars().all()
            out = [self._evidence_row(r) for r in rows]
        if tag:
            out = [r for r in out if tag in (r.get("tags") or [])]
        return out

    @staticmethod
    def _evidence_row(row) -> dict:
        return {"id": row.id, "program_id": row.program_id, "kind": row.kind,
                "path": row.path, "sha256": row.sha256, "size": row.size,
                "mime": row.mime, "encrypted": row.encrypted,
                "tags": json.loads(row.tags or "[]"),
                "metadata": json.loads(row.meta or "{}"),
                "created_at": row.created_at}

    def link_evidence(self, finding_id: int, evidence_id: int) -> int:
        with self.session() as s:
            existing = s.execute(select(EvidenceLink).where(
                EvidenceLink.finding_id == finding_id,
                EvidenceLink.evidence_id == evidence_id)).scalar_one_or_none()
            if existing:
                return existing.id
            row = EvidenceLink(finding_id=finding_id, evidence_id=evidence_id)
            s.add(row)
            s.commit()
            return row.id

    def list_evidence_links(self, finding_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(EvidenceLink).where(
                EvidenceLink.finding_id == finding_id)
                .order_by(EvidenceLink.id.desc())).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id,
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    def append_evidence_chain(self, evidence_id: int, prev_hash: str,
                              chain_hash: str) -> int:
        with self.session() as s:
            row = EvidenceChain(evidence_id=evidence_id, prev_hash=prev_hash,
                                hash=chain_hash)
            s.add(row)
            s.commit()
            return row.id

    def get_chain_head(self) -> str:
        with self.session() as s:
            row = s.execute(select(EvidenceChain)
                            .order_by(EvidenceChain.id.desc())).scalars().first()
            return row.hash if row else ""

    def list_evidence_chain(self, limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(EvidenceChain)
                             .order_by(EvidenceChain.id.asc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "evidence_id": r.evidence_id,
                     "prev_hash": r.prev_hash, "hash": r.hash,
                     "created_at": r.created_at} for r in rows]

    # ---- bugcrowd report generation (spec 15) ----------------------------

    def create_report_template(self, name: str, body: str, version: str = "1",
                               fmt: str = "md") -> int:
        with self.session() as s:
            row = ReportTemplate(name=name, version=version, format=fmt,
                                 body=body)
            s.add(row)
            s.commit()
            return row.id

    def list_report_templates(self, limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ReportTemplate)
                             .order_by(ReportTemplate.id.asc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "name": r.name, "version": r.version,
                     "format": r.format, "body": r.body,
                     "created_at": r.created_at} for r in rows]

    def get_report_template(self, name: str) -> dict | None:
        with self.session() as s:
            row = s.execute(select(ReportTemplate)
                            .where(ReportTemplate.name == name)
                            .order_by(ReportTemplate.id.desc())).scalars().first()
            if not row:
                return None
            return {"id": row.id, "name": row.name, "version": row.version,
                    "format": row.format, "body": row.body,
                    "created_at": row.created_at}

    def create_finding_report(self, finding_id: int, fmt: str, template: str,
                              path: str, sha256: str) -> int:
        with self.session() as s:
            row = FindingReport(finding_id=finding_id, format=fmt,
                                template=template, path=path, sha256=sha256)
            s.add(row)
            s.commit()
            return row.id

    def list_finding_reports(self, finding_id: int | None = None,
                             limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(FindingReport)
            if finding_id is not None:
                stmt = stmt.where(FindingReport.finding_id == finding_id)
            rows = s.execute(stmt.order_by(FindingReport.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id, "format": r.format,
                     "template": r.template, "path": r.path,
                     "sha256": r.sha256, "created_at": r.created_at}
                    for r in rows]

    def get_finding_report(self, report_id: int) -> dict | None:
        with self.session() as s:
            r = s.get(FindingReport, report_id)
            if not r:
                return None
            return {"id": r.id, "finding_id": r.finding_id, "format": r.format,
                    "template": r.template, "path": r.path,
                    "sha256": r.sha256, "created_at": r.created_at}

    # ---- technology intelligence (spec 16) -------------------------------

    def upsert_technology(self, name: str, category: str = "",
                          version: str = "", source: str = "",
                          confidence: int = 50, risk: str = "informational",
                          recommendation: str = "") -> int:
        with self.session() as s:
            row = s.execute(select(Technology).where(
                Technology.name == name,
                Technology.category == category,
                Technology.version == version)).scalar_one_or_none()
            if row:
                row.source = source or row.source
                row.confidence = max(row.confidence, int(confidence))
                row.risk = risk or row.risk
                row.recommendation = recommendation or row.recommendation
                s.commit()
                return row.id
            row = Technology(name=name, category=category, version=version,
                             source=source, confidence=int(confidence),
                             risk=risk, recommendation=recommendation)
            s.add(row)
            s.commit()
            return row.id

    def link_tech_asset(self, asset_id: int, technology_id: int,
                        evidence: str = "") -> int:
        with self.session() as s:
            existing = s.execute(select(TechAsset).where(
                TechAsset.asset_id == asset_id,
                TechAsset.technology_id == technology_id)).scalar_one_or_none()
            if existing:
                if evidence:
                    existing.evidence = evidence
                    s.commit()
                return existing.id
            row = TechAsset(asset_id=asset_id, technology_id=technology_id,
                            evidence=evidence)
            s.add(row)
            s.commit()
            return row.id

    def list_technologies(self, category: str | None = None,
                          limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(Technology)
            if category:
                stmt = stmt.where(Technology.category == category)
            rows = s.execute(stmt.order_by(Technology.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "name": r.name, "category": r.category,
                     "version": r.version, "source": r.source,
                     "confidence": r.confidence, "risk": r.risk,
                     "recommendation": r.recommendation,
                     "created_at": r.created_at} for r in rows]

    def list_tech_assets(self, asset_id: int | None = None,
                         limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(TechAsset)
            if asset_id is not None:
                stmt = stmt.where(TechAsset.asset_id == asset_id)
            links = s.execute(stmt.order_by(TechAsset.id.desc())
                              .limit(limit)).scalars().all()
            out = []
            for link in links:
                tech = s.get(Technology, link.technology_id)
                out.append({"id": link.id, "asset_id": link.asset_id,
                            "technology_id": link.technology_id,
                            "name": tech.name if tech else "",
                            "category": tech.category if tech else "",
                            "version": tech.version if tech else "",
                            "risk": tech.risk if tech else "",
                            "evidence": link.evidence,
                            "created_at": link.created_at})
            return out

    def create_tech_rule(self, name: str, category: str, signature: dict,
                         risk: str = "informational",
                         recommendation: str = "") -> int:
        with self.session() as s:
            row = TechRule(name=name, category=category,
                           signature=json.dumps(signature or {}),
                           risk=risk, recommendation=recommendation)
            s.add(row)
            s.commit()
            return row.id

    def list_tech_rules(self, limit: int = 500) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(TechRule)
                             .order_by(TechRule.id.asc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "name": r.name, "category": r.category,
                     "signature": json.loads(r.signature or "{}"),
                     "risk": r.risk, "recommendation": r.recommendation,
                     "created_at": r.created_at} for r in rows]

    # ---- research knowledge base (spec 17) -------------------------------

    def create_kb_entry(self, kind: str, title: str, body: str,
                        program_id: int | None = None, tags: list | None = None,
                        encrypted: bool = False) -> int:
        with self.session() as s:
            row = KBEntry(program_id=program_id, kind=kind, title=title,
                          body=body, encrypted=bool(encrypted),
                          tags=json.dumps(tags or []))
            s.add(row)
            s.commit()
            return row.id

    def get_kb_entry(self, entry_id: int) -> dict | None:
        with self.session() as s:
            r = s.get(KBEntry, entry_id)
            if not r:
                return None
            return {"id": r.id, "program_id": r.program_id, "kind": r.kind,
                    "title": r.title, "body": r.body, "encrypted": r.encrypted,
                    "tags": json.loads(r.tags or "[]"),
                    "created_at": r.created_at, "updated_at": r.updated_at}

    def list_kb_entries(self, kind: str | None = None,
                        program_id: int | None = None, tag: str | None = None,
                        limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(KBEntry)
            if kind:
                stmt = stmt.where(KBEntry.kind == kind)
            if program_id is not None:
                stmt = stmt.where(KBEntry.program_id == program_id)
            rows = s.execute(stmt.order_by(KBEntry.id.desc())
                             .limit(limit)).scalars().all()
            out = [{"id": r.id, "program_id": r.program_id, "kind": r.kind,
                    "title": r.title, "body": r.body, "encrypted": r.encrypted,
                    "tags": json.loads(r.tags or "[]"),
                    "created_at": r.created_at, "updated_at": r.updated_at}
                   for r in rows]
        if tag:
            out = [r for r in out if tag in (r.get("tags") or [])]
        return out

    def update_kb_entry(self, entry_id: int, fields: dict) -> dict | None:
        allowed = {"kind", "title", "body", "tags", "program_id"}
        with self.session() as s:
            r = s.get(KBEntry, entry_id)
            if not r:
                return None
            for key, value in fields.items():
                if key in allowed and value is not None:
                    if key == "tags":
                        value = json.dumps(value)
                    setattr(r, key, value)
            r.updated_at = _now()
            s.commit()
            return self.get_kb_entry(entry_id)

    def delete_kb_entry(self, entry_id: int) -> bool:
        with self.session() as s:
            r = s.get(KBEntry, entry_id)
            if not r:
                return False
            s.delete(r)
            s.commit()
            return True

    def link_kb(self, entry_id: int, finding_id: int | None = None,
                asset_id: int | None = None) -> int:
        with self.session() as s:
            row = KBLink(entry_id=entry_id, finding_id=finding_id,
                         asset_id=asset_id)
            s.add(row)
            s.commit()
            return row.id

    def list_kb_links(self, entry_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(KBLink).where(KBLink.entry_id == entry_id)
                             .order_by(KBLink.id)).scalars().all()
            return [{"id": r.id, "entry_id": r.entry_id,
                     "finding_id": r.finding_id, "asset_id": r.asset_id,
                     "created_at": r.created_at} for r in rows]

    def attach_kb_evidence(self, entry_id: int, evidence_id: int) -> int:
        with self.session() as s:
            row = KBAttachment(entry_id=entry_id, evidence_id=evidence_id)
            s.add(row)
            s.commit()
            return row.id

    def list_kb_attachments(self, entry_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(KBAttachment).where(
                KBAttachment.entry_id == entry_id)
                .order_by(KBAttachment.id)).scalars().all()
            return [{"id": r.id, "entry_id": r.entry_id,
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    # ---- automation workflow engine (spec 18) ----------------------------

    def create_auto_workflow(self, program_id: int, name: str,
                             definition: dict) -> int:
        with self.session() as s:
            row = AutoWorkflow(program_id=program_id, name=name,
                               definition=json.dumps(definition or {}))
            s.add(row)
            s.commit()
            return row.id

    def get_auto_workflow(self, workflow_id: int) -> dict | None:
        with self.session() as s:
            r = s.get(AutoWorkflow, workflow_id)
            if not r:
                return None
            return {"id": r.id, "program_id": r.program_id, "name": r.name,
                    "definition": json.loads(r.definition or "{}"),
                    "status": r.status, "created_at": r.created_at}

    def list_auto_workflows(self, program_id: int | None = None,
                            limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(AutoWorkflow)
            if program_id is not None:
                stmt = stmt.where(AutoWorkflow.program_id == program_id)
            rows = s.execute(stmt.order_by(AutoWorkflow.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "definition": json.loads(r.definition or "{}"),
                     "status": r.status, "created_at": r.created_at}
                    for r in rows]

    def create_auto_run(self, workflow_id: int, status: str = "pending") -> int:
        with self.session() as s:
            row = AutoWorkflowRun(workflow_id=workflow_id, status=status)
            s.add(row)
            s.commit()
            return row.id

    def finish_auto_run(self, run_id: int, status: str,
                        stats: dict | None = None) -> None:
        with self.session() as s:
            r = s.get(AutoWorkflowRun, run_id)
            if r:
                r.status = status
                r.finished_at = _now()
                r.stats = json.dumps(stats or {}, default=str)
                s.commit()

    def list_auto_runs(self, workflow_id: int | None = None,
                       limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(AutoWorkflowRun)
            if workflow_id is not None:
                stmt = stmt.where(AutoWorkflowRun.workflow_id == workflow_id)
            rows = s.execute(stmt.order_by(AutoWorkflowRun.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "workflow_id": r.workflow_id, "status": r.status,
                     "started_at": r.started_at, "finished_at": r.finished_at,
                     "stats": json.loads(r.stats or "{}")} for r in rows]

    def add_auto_step(self, run_id: int, step: str, status: str = "pending",
                      attempts: int = 0, output: dict | None = None) -> int:
        with self.session() as s:
            row = AutoWorkflowStep(run_id=run_id, step=step, status=status,
                                   attempts=attempts,
                                   output=json.dumps(output or {}, default=str))
            s.add(row)
            s.commit()
            return row.id

    def update_auto_step(self, step_id: int, status: str,
                         attempts: int | None = None,
                         output: dict | None = None) -> None:
        with self.session() as s:
            r = s.get(AutoWorkflowStep, step_id)
            if not r:
                return
            r.status = status
            if attempts is not None:
                r.attempts = attempts
            if output is not None:
                r.output = json.dumps(output, default=str)
            s.commit()

    def list_auto_steps(self, run_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(AutoWorkflowStep)
                             .where(AutoWorkflowStep.run_id == run_id)
                             .order_by(AutoWorkflowStep.id)).scalars().all()
            return [{"id": r.id, "run_id": r.run_id, "step": r.step,
                     "status": r.status, "attempts": r.attempts,
                     "output": json.loads(r.output or "{}"),
                     "created_at": r.created_at} for r in rows]

    def create_auto_schedule(self, workflow_id: int, cron: str,
                             enabled: bool = True) -> int:
        with self.session() as s:
            row = AutoSchedule(workflow_id=workflow_id, cron=cron,
                               enabled=bool(enabled))
            s.add(row)
            s.commit()
            return row.id

    def list_auto_schedules(self, workflow_id: int | None = None,
                            limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(AutoSchedule)
            if workflow_id is not None:
                stmt = stmt.where(AutoSchedule.workflow_id == workflow_id)
            rows = s.execute(stmt.order_by(AutoSchedule.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "workflow_id": r.workflow_id, "cron": r.cron,
                     "enabled": r.enabled, "created_at": r.created_at}
                    for r in rows]

    def upsert_analytics_daily(self, program_id: int, date: str, assets: int,
                               findings: int, confirmed: int,
                               risk_score: int) -> int:
        with self.session() as s:
            row = s.execute(select(AnalyticsDaily).where(
                AnalyticsDaily.program_id == program_id,
                AnalyticsDaily.date == date)).scalar_one_or_none()
            if row is None:
                row = AnalyticsDaily(program_id=program_id, date=date)
                s.add(row)
            row.assets = int(assets)
            row.findings = int(findings)
            row.confirmed = int(confirmed)
            row.risk_score = int(risk_score)
            s.commit()
            return row.id

    def list_analytics_daily(self, program_id: int, start: str | None = None,
                             end: str | None = None,
                             limit: int = 3650) -> list[dict]:
        with self.session() as s:
            stmt = select(AnalyticsDaily).where(
                AnalyticsDaily.program_id == program_id)
            if start:
                stmt = stmt.where(AnalyticsDaily.date >= start)
            if end:
                stmt = stmt.where(AnalyticsDaily.date <= end)
            rows = s.execute(stmt.order_by(AnalyticsDaily.date)
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "date": r.date,
                     "assets": r.assets, "findings": r.findings,
                     "confirmed": r.confirmed, "risk_score": r.risk_score}
                    for r in rows]

    def upsert_analytics_tech(self, program_id: int, date: str,
                              technology: str, count: int) -> int:
        with self.session() as s:
            row = s.execute(select(AnalyticsTech).where(
                AnalyticsTech.program_id == program_id,
                AnalyticsTech.date == date,
                AnalyticsTech.technology == technology)).scalar_one_or_none()
            if row is None:
                row = AnalyticsTech(program_id=program_id, date=date,
                                    technology=technology)
                s.add(row)
            row.count = int(count)
            s.commit()
            return row.id

    def list_analytics_tech(self, program_id: int, start: str | None = None,
                            end: str | None = None,
                            limit: int = 100000) -> list[dict]:
        with self.session() as s:
            stmt = select(AnalyticsTech).where(
                AnalyticsTech.program_id == program_id)
            if start:
                stmt = stmt.where(AnalyticsTech.date >= start)
            if end:
                stmt = stmt.where(AnalyticsTech.date <= end)
            rows = s.execute(stmt.order_by(AnalyticsTech.date)
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "date": r.date,
                     "technology": r.technology, "count": r.count}
                    for r in rows]

    def upsert_analytics_severity(self, program_id: int, date: str,
                                  severity: str, count: int) -> int:
        with self.session() as s:
            row = s.execute(select(AnalyticsSeverity).where(
                AnalyticsSeverity.program_id == program_id,
                AnalyticsSeverity.date == date,
                AnalyticsSeverity.severity == severity)).scalar_one_or_none()
            if row is None:
                row = AnalyticsSeverity(program_id=program_id, date=date,
                                        severity=severity)
                s.add(row)
            row.count = int(count)
            s.commit()
            return row.id

    def list_analytics_severity(self, program_id: int, start: str | None = None,
                                end: str | None = None,
                                limit: int = 100000) -> list[dict]:
        with self.session() as s:
            stmt = select(AnalyticsSeverity).where(
                AnalyticsSeverity.program_id == program_id)
            if start:
                stmt = stmt.where(AnalyticsSeverity.date >= start)
            if end:
                stmt = stmt.where(AnalyticsSeverity.date <= end)
            rows = s.execute(stmt.order_by(AnalyticsSeverity.date)
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "date": r.date,
                     "severity": r.severity, "count": r.count}
                    for r in rows]

    def add_legal_hold(self, program_id: int, reason: str = "",
                       asset_value: str | None = None) -> int:
        with self.session() as s:
            row = LegalHold(program_id=program_id, reason=reason,
                            asset_value=asset_value)
            s.add(row)
            s.commit()
            return row.id

    def list_legal_holds(self, program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(LegalHold)
            if program_id is not None:
                stmt = stmt.where(LegalHold.program_id == program_id)
            rows = s.execute(stmt.order_by(LegalHold.id.desc())).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "asset_value": r.asset_value, "reason": r.reason,
                     "created_at": r.created_at,
                     "released_at": r.released_at,
                     "released_by": r.released_by,
                     "active": r.released_at is None} for r in rows]

    def remove_legal_hold(self, hold_id: int,
                          released_by: str | None = None) -> bool:
        """Soft-release a hold, preserving the audit trail.

        Stamps ``released_at``/``released_by`` instead of deleting the row,
        so the hold's history stays queryable. Returns False when the hold
        does not exist or was already released (callers map that to 404).
        """
        with self.session() as s:
            row = s.get(LegalHold, hold_id)
            if row is None or row.released_at is not None:
                return False
            row.released_at = _now()
            row.released_by = released_by
            s.commit()
            return True

    def is_legal_hold(self, program_id: int,
                      asset_value: str | None = None) -> bool:
        with self.session() as s:
            active = LegalHold.released_at.is_(None)
            stmt = select(LegalHold.id).where(
                LegalHold.program_id == program_id, active)
            rows = s.execute(stmt).scalars().all()
            if not rows:
                return False
            if asset_value is None:
                return True
            holds = s.execute(select(LegalHold).where(
                LegalHold.program_id == program_id, active)).scalars().all()
            return any(h.asset_value in (None, asset_value) for h in holds)

    def held_program_ids(self) -> list[int]:
        with self.session() as s:
            rows = s.execute(select(LegalHold.program_id).where(
                LegalHold.asset_value.is_(None),
                LegalHold.released_at.is_(None))).scalars().all()
            return sorted(set(rows))

    def list_finding_comments(self, finding_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(FindingComment).where(
                FindingComment.finding_id == finding_id)
                .order_by(FindingComment.id)).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id, "author": r.author,
                     "body": r.body, "internal": r.internal,
                     "created_at": r.created_at} for r in rows]

    def list_notifications(self, limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Notification).order_by(
                Notification.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "finding_id": r.finding_id, "channel": r.channel,
                     "payload": r.payload, "created_at": r.created_at}
                    for r in rows]

    def list_tasks(self, limit: int = 100, status: str | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Task)
            if status:
                stmt = stmt.where(Task.status == status)
            rows = s.execute(stmt.order_by(Task.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "name": r.name, "queue": r.queue,
                     "status": r.status, "attempts": r.attempts,
                     "max_attempts": r.max_attempts, "worker": r.worker,
                     "payload": r.payload, "result": r.result,
                     "error": r.error, "created_at": r.created_at,
                     "updated_at": r.updated_at} for r in rows]

    def list_roles(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Role).order_by(Role.name)).scalars().all()
            return [{"id": r.id, "name": r.name,
                     "permissions": json.loads(r.permissions or "[]"),
                     "created_at": r.created_at} for r in rows]

    def list_scans(self, limit: int = 100, offset: int = 0,
                   domain_id: int | None = None,
                   program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Scan)
            if domain_id is not None:
                stmt = stmt.where(Scan.domain_id == domain_id)
            if program_id is not None:
                stmt = stmt.where(Scan.program_id == program_id)
            rows = s.execute(stmt.order_by(Scan.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": sc.id, "domain_id": sc.domain_id,
                     "program_id": sc.program_id, "started_at": sc.started_at,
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

    def list_reports(self, limit: int = 100, offset: int = 0,
                     program_id: int | None = None) -> list[dict]:
        with self.session() as s:
            stmt = select(Report)
            if program_id is not None:
                stmt = stmt.where(Report.scan_id.in_(
                    select(Scan.id).where(Scan.program_id == program_id)))
            rows = s.execute(stmt.order_by(Report.id.desc())
                             .limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "scan_id": r.scan_id, "path": r.path,
                     "format": r.format, "created_at": r.created_at} for r in rows]

    def list_users(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(User).order_by(User.id)).scalars().all()
            return [{"id": u.id, "username": u.username, "email": u.email,
                     "role": u.role, "totp_enabled": bool(u.totp_secret),
                     "created_at": u.created_at} for u in rows]

    def _set_schema_version(self, version: str) -> None:
        with self.session() as s:
            row = s.get(Meta, "schema_version")
            if row:
                row.value = version
            else:
                s.add(Meta(key="schema_version", value=version))
            s.commit()

    def schema_version(self) -> str:
        with self.session() as s:
            row = s.get(Meta, "schema_version")
            return row.value if row else "0"

    def integrity_check(self) -> dict:
        """Validate data integrity (SQLite PRAGMA; server DBs run a trivial query)."""
        try:
            with self.engine.connect() as conn:
                if self.engine.dialect.name == "sqlite":
                    res = conn.exec_driver_sql("PRAGMA integrity_check").scalar()
                    ok = str(res).lower() == "ok"
                    return {"ok": ok, "detail": str(res)}
                conn.exec_driver_sql("SELECT 1")
                return {"ok": True, "detail": "ok"}
        except Exception as exc:
            return {"ok": False, "detail": str(exc)}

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
        Path(dest).parent.mkdir(parents=True, exist_ok=True)
        if self.path.startswith(("postgresql", "postgres://")):
            import subprocess
            url = self.path.replace("postgresql+psycopg://", "postgresql://")
            subprocess.run(["pg_dump", "--dbname", url, "--file", dest],
                           check=True)
            return dest
        if self.path.startswith("mysql"):
            raise RuntimeError("MySQL backup requires mysqldump integration")
        shutil.copyfile(self.path, dest)
        return dest

    def restore(self, src: str | Path) -> None:
        """Restore the database from a backup file (closes current engine first)."""
        src = str(src)
        if not Path(src).exists():
            raise FileNotFoundError(f"backup not found: {src}")
        if self.path.startswith(("postgresql", "postgres://")):
            import subprocess
            url = self.path.replace("postgresql+psycopg://", "postgresql://")
            subprocess.run(["psql", "--dbname", url, "--file", src], check=True)
            self.engine.dispose()
            self.engine = create_engine(self.path, future=True)
            Base.metadata.create_all(self.engine)
            self.session_factory = sessionmaker(
                bind=self.engine, expire_on_commit=False)
            return
        if self.path.startswith("mysql"):
            raise RuntimeError("MySQL restore requires mysql integration")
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
        except Exception:
            checks["connectivity"] = False
        try:
            with self.session() as s:
                tables = s.execute(select(func.count()).select_from(Subdomain)).scalar() or 0
                findings = s.execute(select(func.count()).select_from(Finding)).scalar() or 0
            checks["schema"] = True
        except Exception:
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

    def purge_old_scans(self, retention_days: int, keep_subdomains: bool = True,
                        exclude_program_ids: list[int] | None = None) -> dict:
        """Delete scans (and optionally their findings) older than ``retention_days``.

        Returns a summary of what was removed. Subdomains are retained by default so
        the asset inventory history is preserved. Programs in ``exclude_program_ids``
        (e.g. under legal hold) are skipped entirely.
        """
        if retention_days < 0:
            raise ValueError("retention_days must be >= 0")
        cutoff = datetime.fromtimestamp(
            datetime.now(UTC).timestamp() - retention_days * 86400, UTC
        ).isoformat()
        removed = {"scans": 0, "findings": 0}
        with self.session() as s:
            stmt = select(Scan).where(Scan.started_at < cutoff)
            if exclude_program_ids:
                stmt = stmt.where(Scan.program_id.notin_(exclude_program_ids))
            old = s.execute(stmt).scalars().all()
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

    def cancel_queued_jobs(self) -> int:
        """Mark every queued job as failed/cancelled. Returns count affected."""
        with self.session() as s:
            rows = s.execute(select(Job).where(
                Job.status == "queued")).scalars().all()
            for j in rows:
                j.status = "failed"
                j.result = json.dumps({"cancelled": True})
                j.updated_at = _now()
            s.commit()
            return len(rows)

    # ---- Attack Path methods ----
    def create_attack_path(self, program_id: int, name: str,
                           score: float = 0.0, metadata: dict | None = None) -> int:
        with self.session() as s:
            path = AttackPath(program_id=program_id, name=name,
                              score=score, extra_data=json.dumps(metadata or {}))
            s.add(path)
            s.commit()
            return path.id

    def get_attack_path(self, path_id: int) -> dict | None:
        with self.session() as s:
            path = s.get(AttackPath, path_id)
            if not path:
                return None
            return {"id": path.id, "program_id": path.program_id,
                    "name": path.name, "score": path.score,
                    "metadata": json.loads(path.extra_data or "{}"),
                    "created_at": path.created_at}

    def list_attack_paths(self, program_id: int, limit: int = 100,
                          offset: int = 0) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(AttackPath).where(
                AttackPath.program_id == program_id).order_by(
                AttackPath.score.desc()).limit(limit).offset(offset)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "name": r.name, "score": r.score,
                     "metadata": json.loads(r.extra_data or "{}"),
                     "created_at": r.created_at} for r in rows]

    def delete_attack_path(self, path_id: int) -> bool:
        with self.session() as s:
            path = s.get(AttackPath, path_id)
            if not path:
                return False
            # Cascade delete nodes and edges
            s.execute(delete(AttackPathEdge).where(AttackPathEdge.path_id == path_id))
            s.execute(delete(AttackPathNode).where(AttackPathNode.path_id == path_id))
            s.delete(path)
            s.commit()
            return True

    def add_attack_path_node(self, path_id: int, node_type: str,
                             label: str, severity: str = "info",
                             asset_id: int | None = None,
                             finding_id: int | None = None,
                             metadata: dict | None = None,
                             order: int = 0) -> int:
        with self.session() as s:
            node = AttackPathNode(path_id=path_id, node_type=node_type,
                                  asset_id=asset_id, finding_id=finding_id,
                                  label=label, severity=severity,
                                  extra_data=json.dumps(metadata or {}),
                                  order=order)
            s.add(node)
            s.commit()
            return node.id

    def list_attack_path_nodes(self, path_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(AttackPathNode).where(
                AttackPathNode.path_id == path_id).order_by(
                AttackPathNode.order)).scalars().all()
            return [{"id": r.id, "path_id": r.path_id,
                     "node_type": r.node_type, "asset_id": r.asset_id,
                     "finding_id": r.finding_id, "label": r.label,
                     "severity": r.severity,
                     "metadata": json.loads(r.extra_data or "{}"),
                     "order": r.order} for r in rows]

    def add_attack_path_edge(self, path_id: int, src_node_id: int,
                             dst_node_id: int, relation: str,
                             metadata: dict | None = None,
                             order: int = 0) -> int:
        with self.session() as s:
            edge = AttackPathEdge(path_id=path_id, src_node_id=src_node_id,
                                  dst_node_id=dst_node_id, relation=relation,
                                  extra_data=json.dumps(metadata or {}),
                                  order=order)
            s.add(edge)
            s.commit()
            return edge.id

    def list_attack_path_edges(self, path_id: int) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(AttackPathEdge).where(
                AttackPathEdge.path_id == path_id).order_by(
                AttackPathEdge.order)).scalars().all()
            return [{"id": r.id, "path_id": r.path_id,
                     "src_node_id": r.src_node_id, "dst_node_id": r.dst_node_id,
                     "relation": r.relation,
                     "metadata": json.loads(r.extra_data or "{}"),
                     "order": r.order} for r in rows]

    def get_attack_path_full(self, path_id: int) -> dict | None:
        """Get full attack path with nodes and edges."""
        path = self.get_attack_path(path_id)
        if not path:
            return None
        path["nodes"] = self.list_attack_path_nodes(path_id)
        path["edges"] = self.list_attack_path_edges(path_id)
        return path

    # ---- Vulnerability research layer ----

    @staticmethod
    def _endpoint_profile_row(r: EndpointProfile) -> dict:
        return {"id": r.id, "program_id": r.program_id, "url": r.url,
                "method": r.method,
                "classifications": json.loads(r.classifications or "[]"),
                "auth_required": r.auth_required,
                "authorization_expected": bool(r.authorization_expected),
                "sensitive_data": r.sensitive_data,
                "params": json.loads(r.params or "[]"),
                "returns_hint": r.returns_hint, "risk": r.risk,
                "confidence": r.confidence,
                "rationale": json.loads(r.rationale or "[]"),
                "source": r.source, "created_at": r.created_at,
                "updated_at": r.updated_at}

    def upsert_endpoint_profile(self, program_id: int, url: str,
                                method: str, profile: dict) -> int:
        method = (method or "GET").upper()
        with self.session() as s:
            row = s.execute(select(EndpointProfile).where(
                EndpointProfile.program_id == program_id,
                EndpointProfile.url == url,
                EndpointProfile.method == method)).scalar_one_or_none()
            if row is None:
                row = EndpointProfile(program_id=program_id, url=url,
                                      method=method)
                s.add(row)
            row.classifications = json.dumps(
                profile.get("classifications") or [])
            row.auth_required = profile.get("auth_required") or "unknown"
            row.authorization_expected = bool(
                profile.get("authorization_expected"))
            row.sensitive_data = profile.get("sensitive_data") or "unknown"
            row.params = json.dumps(profile.get("params") or [])
            row.returns_hint = profile.get("returns_hint") or ""
            row.risk = profile.get("risk") or "low"
            row.confidence = int(profile.get("confidence") or 0)
            row.rationale = json.dumps(profile.get("rationale") or [])
            row.source = profile.get("source") or "crawl"
            row.updated_at = _now()
            s.commit()
            return row.id

    def get_endpoint_profile(self, program_id: int, url: str,
                             method: str | None = None) -> dict | None:
        with self.session() as s:
            stmt = select(EndpointProfile).where(
                EndpointProfile.program_id == program_id,
                EndpointProfile.url == url)
            if method:
                stmt = stmt.where(EndpointProfile.method == method.upper())
            row = s.execute(stmt.order_by(
                EndpointProfile.id.desc()).limit(1)).scalar_one_or_none()
            return self._endpoint_profile_row(row) if row else None

    def list_endpoint_profiles(self, program_id: int, risk: str | None = None,
                               classification: str | None = None,
                               limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(EndpointProfile).where(
                EndpointProfile.program_id == program_id)
            if risk:
                stmt = stmt.where(EndpointProfile.risk == risk)
            rows = s.execute(stmt.order_by(EndpointProfile.id.desc())
                             .limit(limit)).scalars().all()
            out = [self._endpoint_profile_row(r) for r in rows]
        if classification:
            out = [p for p in out
                   if classification in (p.get("classifications") or [])]
        return out

    @staticmethod
    def _hypothesis_row(r: SecurityHypothesis) -> dict:
        return {"id": r.id, "program_id": r.program_id,
                "profile_id": r.profile_id, "url": r.url,
                "category": r.category, "statement": r.statement,
                "rationale": r.rationale,
                "suggested_validation": r.suggested_validation,
                "priority": r.priority, "status": r.status,
                "signals": json.loads(r.signals or "[]"),
                "created_at": r.created_at, "updated_at": r.updated_at}

    def add_hypothesis(self, program_id: int, url: str, category: str,
                       statement: str, rationale: str = "",
                       suggested_validation: str = "", priority: int = 50,
                       signals: list | None = None,
                       profile_id: int | None = None) -> int:
        with self.session() as s:
            row = s.execute(select(SecurityHypothesis).where(
                SecurityHypothesis.program_id == program_id,
                SecurityHypothesis.url == url,
                SecurityHypothesis.category == category)).scalar_one_or_none()
            if row is None:
                row = SecurityHypothesis(program_id=program_id, url=url,
                                         category=category,
                                         statement=statement)
                s.add(row)
            row.statement = statement or row.statement
            row.rationale = rationale or row.rationale
            row.suggested_validation = (
                suggested_validation or row.suggested_validation)
            row.priority = int(priority)
            row.signals = json.dumps(signals or [])
            if profile_id is not None:
                row.profile_id = profile_id
            row.updated_at = _now()
            s.commit()
            return row.id

    def list_hypotheses(self, program_id: int, status: str | None = None,
                        url: str | None = None,
                        category: str | None = None,
                        limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(SecurityHypothesis).where(
                SecurityHypothesis.program_id == program_id)
            if status:
                stmt = stmt.where(SecurityHypothesis.status == status)
            if url:
                stmt = stmt.where(SecurityHypothesis.url == url)
            if category:
                stmt = stmt.where(SecurityHypothesis.category == category)
            rows = s.execute(stmt.order_by(SecurityHypothesis.priority.desc(),
                                           SecurityHypothesis.id.desc())
                             .limit(limit)).scalars().all()
            return [self._hypothesis_row(r) for r in rows]

    def set_hypothesis_status(self, hypothesis_id: int, status: str) -> bool:
        with self.session() as s:
            row = s.get(SecurityHypothesis, hypothesis_id)
            if row is None:
                return False
            row.status = status
            row.updated_at = _now()
            s.commit()
            return True

    def record_mutation(self, program_id: int, url: str, kind: str,
                        description: str = "",
                        request_summary: dict | None = None,
                        response_summary: dict | None = None,
                        diff_summary: dict | None = None,
                        behavior_changed: bool = False,
                        evidence_id: int | None = None) -> int:
        with self.session() as s:
            row = RequestMutation(
                program_id=program_id, url=url, kind=kind,
                description=description,
                request_summary=json.dumps(request_summary or {}),
                response_summary=json.dumps(response_summary or {}),
                diff_summary=json.dumps(diff_summary or {}),
                behavior_changed=bool(behavior_changed),
                evidence_id=evidence_id)
            s.add(row)
            s.commit()
            return row.id

    def list_mutations(self, program_id: int, url: str | None = None,
                       behavior_changed: bool | None = None,
                       limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(RequestMutation).where(
                RequestMutation.program_id == program_id)
            if url:
                stmt = stmt.where(RequestMutation.url == url)
            if behavior_changed is not None:
                stmt = stmt.where(
                    RequestMutation.behavior_changed == bool(behavior_changed))
            rows = s.execute(stmt.order_by(RequestMutation.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "url": r.url,
                     "kind": r.kind, "description": r.description,
                     "request_summary": json.loads(r.request_summary or "{}"),
                     "response_summary": json.loads(r.response_summary or "{}"),
                     "diff_summary": json.loads(r.diff_summary or "{}"),
                     "behavior_changed": bool(r.behavior_changed),
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    def add_recommendation(self, program_id: int, subject_kind: str,
                           subject_ref: str, recommendation: str,
                           rationale: str = "", priority: int = 50) -> int:
        with self.session() as s:
            row = s.execute(select(ResearchRecommendation).where(
                ResearchRecommendation.program_id == program_id,
                ResearchRecommendation.subject_kind == subject_kind,
                ResearchRecommendation.subject_ref == subject_ref,
                ResearchRecommendation.recommendation == recommendation,
                ResearchRecommendation.status == "open")
            ).scalar_one_or_none()
            if row is None:
                row = ResearchRecommendation(
                    program_id=program_id, subject_kind=subject_kind,
                    subject_ref=subject_ref, recommendation=recommendation)
                s.add(row)
            row.rationale = rationale or row.rationale
            row.priority = max(int(priority), int(row.priority or 0)) \
                if row.id else int(priority)
            row.updated_at = _now()
            s.commit()
            return row.id

    def list_recommendations(self, program_id: int,
                             status: str | None = "open",
                             limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(ResearchRecommendation).where(
                ResearchRecommendation.program_id == program_id)
            if status:
                stmt = stmt.where(ResearchRecommendation.status == status)
            rows = s.execute(stmt.order_by(
                ResearchRecommendation.priority.desc(),
                ResearchRecommendation.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "subject_kind": r.subject_kind,
                     "subject_ref": r.subject_ref,
                     "recommendation": r.recommendation,
                     "rationale": r.rationale, "priority": r.priority,
                     "status": r.status, "created_at": r.created_at,
                     "updated_at": r.updated_at} for r in rows]

    def set_recommendation_status(self, recommendation_id: int,
                                  status: str) -> bool:
        with self.session() as s:
            row = s.get(ResearchRecommendation, recommendation_id)
            if row is None:
                return False
            row.status = status
            row.updated_at = _now()
            s.commit()
            return True

    def record_learning(self, program_id: int | None, subject: str,
                        outcome: str, delta: int = 0, detail: str = "",
                        actor: str = "system") -> int:
        with self.session() as s:
            row = LearningRecord(program_id=program_id, subject=subject,
                                 outcome=outcome, delta=int(delta),
                                 detail=detail, actor=actor)
            s.add(row)
            s.commit()
            return row.id

    def list_learning(self, program_id: int | None = None,
                      limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(LearningRecord)
            if program_id is not None:
                stmt = stmt.where(or_(LearningRecord.program_id == program_id,
                                      LearningRecord.program_id.is_(None)))
            rows = s.execute(stmt.order_by(LearningRecord.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "subject": r.subject, "outcome": r.outcome,
                     "delta": r.delta, "detail": r.detail, "actor": r.actor,
                     "created_at": r.created_at} for r in rows]

    def learning_adjustments(self, program_id: int | None = None,
                             clamp: int = 40) -> dict[str, int]:
        """Summed per-subject confidence/priority deltas, clamped."""
        totals: dict[str, int] = {}
        for rec in self.list_learning(program_id, limit=5000):
            totals[rec["subject"]] = totals.get(rec["subject"], 0) + \
                int(rec.get("delta") or 0)
        return {k: max(-clamp, min(clamp, v)) for k, v in totals.items()}

    # ---- Adaptive reasoning decision ledger ----

    def record_reasoning_decision(self, program_id: int, kind: str,
                                  subject_kind: str, subject_ref: str,
                                  decision: str, confidence: int = 0,
                                  rationale: str = "",
                                  evidence_refs: list | None = None,
                                  alternatives: list | None = None) -> int:
        with self.session() as s:
            row = ReasoningDecision(
                program_id=program_id, kind=kind,
                subject_kind=subject_kind, subject_ref=subject_ref,
                decision=decision,
                confidence=max(0, min(100, int(confidence or 0))),
                rationale=rationale,
                evidence_refs=json.dumps(evidence_refs or []),
                alternatives=json.dumps(alternatives or []))
            s.add(row)
            s.commit()
            return row.id

    def list_reasoning_decisions(self, program_id: int,
                                 kind: str | None = None,
                                 subject_kind: str | None = None,
                                 subject_ref: str | None = None,
                                 limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(ReasoningDecision).where(
                ReasoningDecision.program_id == program_id)
            if kind:
                stmt = stmt.where(ReasoningDecision.kind == kind)
            if subject_kind:
                stmt = stmt.where(
                    ReasoningDecision.subject_kind == subject_kind)
            if subject_ref:
                stmt = stmt.where(
                    ReasoningDecision.subject_ref == subject_ref)
            rows = s.execute(stmt.order_by(ReasoningDecision.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "kind": r.kind,
                     "subject_kind": r.subject_kind,
                     "subject_ref": r.subject_ref, "decision": r.decision,
                     "confidence": r.confidence, "rationale": r.rationale,
                     "evidence_refs": json.loads(r.evidence_refs or "[]"),
                     "alternatives": json.loads(r.alternatives or "[]"),
                     "created_at": r.created_at} for r in rows]

    def get_job(self, job_id: int) -> dict | None:
        with self.session() as s:
            j = s.get(Job, job_id)
            if not j:
                return None
            return {"id": j.id, "root": j.root, "status": j.status, "worker": j.worker,
                    "result": j.result, "created_at": j.created_at, "updated_at": j.updated_at}

    def close(self) -> None:
        self.engine.dispose()

    # ---- Phase 7: worker registry ----
    def register_worker(self, worker_id: str, hostname: str = "",
                        capacity: int = 1) -> dict:
        from .db import WorkerNode
        with self.session() as s:
            w = s.execute(select(WorkerNode).where(
                WorkerNode.worker_id == worker_id)).scalar_one_or_none()
            if w is None:
                w = WorkerNode(worker_id=worker_id, hostname=hostname,
                               capacity=capacity, last_heartbeat=_now(),
                               registered_at=_now())
                s.add(w)
            else:
                w.hostname = hostname or w.hostname
                w.capacity = capacity
            s.commit()
            return self.get_worker(worker_id)

    def heartbeat_worker(self, worker_id: str, status: str = "idle",
                         load: int = 0) -> dict | None:
        from .db import WorkerNode
        with self.session() as s:
            w = s.execute(select(WorkerNode).where(
                WorkerNode.worker_id == worker_id)).scalar_one_or_none()
            if w is None:
                return None
            w.last_heartbeat = _now()
            w.status = status
            w.load = load
            s.commit()
            return self.get_worker(worker_id)

    def get_worker(self, worker_id: str) -> dict | None:
        from .db import WorkerNode
        with self.session() as s:
            w = s.execute(select(WorkerNode).where(
                WorkerNode.worker_id == worker_id)).scalar_one_or_none()
            if w is None:
                return None
            return {"worker_id": w.worker_id, "hostname": w.hostname,
                    "status": w.status, "load": w.load, "capacity": w.capacity,
                    "last_heartbeat": w.last_heartbeat,
                    "registered_at": w.registered_at}

    def list_workers(self, stale_seconds: int = 60) -> list[dict]:
        from .db import WorkerNode
        now = datetime.now(UTC)
        out = []
        with self.session() as s:
            for w in s.execute(select(WorkerNode)).scalars().all():
                try:
                    hb = datetime.fromisoformat(w.last_heartbeat)
                    alive = (now - hb).total_seconds() <= stale_seconds
                except Exception:
                    alive = False
                out.append({"worker_id": w.worker_id, "hostname": w.hostname,
                            "status": w.status, "load": w.load,
                            "capacity": w.capacity,
                            "last_heartbeat": w.last_heartbeat,
                            "alive": alive})
        return out

    # ---- Phase 7: login history / api key meta ----
    def record_login(self, username: str, ip: str = "", user_agent: str = "",
                     ok: bool = True, reason: str = "") -> None:
        from .db import LoginHistory
        with self.session() as s:
            s.add(LoginHistory(username=username, ip=ip, user_agent=user_agent,
                               ok=ok, reason=reason, ts=_now()))
            s.commit()

    def login_history(self, username: str | None = None,
                      limit: int = 100) -> list[dict]:
        from .db import LoginHistory
        with self.session() as s:
            stmt = select(LoginHistory).order_by(LoginHistory.id.desc()).limit(limit)
            if username:
                stmt = select(LoginHistory).where(
                    LoginHistory.username == username
                ).order_by(LoginHistory.id.desc()).limit(limit)
            return [{"id": r.id, "username": r.username, "ts": r.ts, "ip": r.ip,
                     "user_agent": r.user_agent, "ok": r.ok, "reason": r.reason}
                    for r in s.execute(stmt).scalars().all()]

    def set_api_key_meta(self, key_prefix: str, scopes: list[str],
                         expires_at: str | None = None,
                         rotated_from: str | None = None) -> None:
        import json as _json

        from .db import ApiKeyMeta
        with self.session() as s:
            row = s.execute(select(ApiKeyMeta).where(
                ApiKeyMeta.key_prefix == key_prefix)).scalar_one_or_none()
            if row is None:
                s.add(ApiKeyMeta(key_prefix=key_prefix,
                                 scopes=_json.dumps(scopes),
                                 expires_at=expires_at,
                                 rotated_from=rotated_from, created_at=_now()))
            else:
                row.scopes = _json.dumps(scopes)
                row.expires_at = expires_at
            s.commit()

    def api_key_meta(self, key_prefix: str) -> dict | None:
        import json as _json

        from .db import ApiKeyMeta
        with self.session() as s:
            row = s.execute(select(ApiKeyMeta).where(
                ApiKeyMeta.key_prefix == key_prefix)).scalar_one_or_none()
            if row is None:
                return None
            return {"key_prefix": row.key_prefix,
                    "scopes": _json.loads(row.scopes or "[]"),
                    "expires_at": row.expires_at,
                    "rotated_from": row.rotated_from,
                    "revoked": row.revoked}

    def revoke_api_key(self, key_prefix: str) -> None:
        from .db import ApiKeyMeta
        with self.session() as s:
            row = s.execute(select(ApiKeyMeta).where(
                ApiKeyMeta.key_prefix == key_prefix)).scalar_one_or_none()
            if row:
                row.revoked = True
                s.commit()

    def list_api_keys(self) -> list[dict]:
        import json as _json

        from .db import ApiKeyMeta
        with self.session() as s:
            rows = s.execute(select(ApiKeyMeta)).scalars().all()
            return [{"key_prefix": r.key_prefix,
                     "scopes": _json.loads(r.scopes or "[]"),
                     "expires_at": r.expires_at,
                     "rotated_from": r.rotated_from,
                     "revoked": r.revoked,
                     "created_at": r.created_at} for r in rows]

    # ---- Phase 7: evidence attachments ----
    def add_evidence(self, finding_id: int, filename: str, path: str,
                     sha256: str = "", program_id: int | None = None) -> int:
        from .db import EvidenceAttachment
        with self.session() as s:
            if program_id is None:
                finding = s.get(Finding, finding_id)
                program_id = finding.program_id if finding else None
            n = s.execute(select(EvidenceAttachment).where(
                EvidenceAttachment.finding_id == finding_id)).scalars().all()
            version = (max((e.version for e in n), default=0) + 1)
            a = EvidenceAttachment(finding_id=finding_id, program_id=program_id,
                                   filename=filename,
                                   path=path, sha256=sha256, version=version,
                                   created_at=_now())
            s.add(a)
            s.commit()
            return a.id

    def list_evidence(self, finding_id: int) -> list[dict]:
        from .db import EvidenceAttachment
        with self.session() as s:
            rows = s.execute(select(EvidenceAttachment).where(
                EvidenceAttachment.finding_id == finding_id)
                .order_by(EvidenceAttachment.version)).scalars().all()
            return [{"id": a.id, "program_id": a.program_id,
                     "filename": a.filename, "path": a.path,
                     "sha256": a.sha256, "version": a.version,
                     "created_at": a.created_at} for a in rows]

    # ---- Phase 7: report metadata ----
    def add_report_meta(self, path: str, fmt: str,
                        scan_id: int | None = None) -> int:
        from .db import ReportMeta
        with self.session() as s:
            r = ReportMeta(path=path, fmt=fmt, scan_id=scan_id,
                           status="draft", created_at=_now())
            s.add(r)
            s.commit()
            return r.id

    def list_report_meta(self, limit: int = 100) -> list[dict]:
        from .db import ReportMeta
        with self.session() as s:
            rows = s.execute(select(ReportMeta).order_by(
                ReportMeta.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "path": r.path, "fmt": r.fmt,
                     "status": r.status, "approved_by": r.approved_by,
                     "signed": r.signed, "created_at": r.created_at}
                    for r in rows]

    def set_report_status(self, report_id: int, status: str,
                          approved_by: str | None = None) -> None:
        from .db import ReportMeta
        with self.session() as s:
            r = s.get(ReportMeta, report_id)
            if r:
                r.status = status
                if approved_by:
                    r.approved_by = approved_by
                s.commit()

    # ---- Phase 7: tenants ----
    def upsert_tenant(self, name: str, settings: dict | None = None,
                      policy: dict | None = None,
                      quotas: dict | None = None) -> int:
        import json as _json

        from .db import Tenant
        with self.session() as s:
            t = s.execute(select(Tenant).where(
                Tenant.name == name)).scalar_one_or_none()
            if t is None:
                t = Tenant(name=name,
                           settings=_json.dumps(settings or {}),
                           policy=_json.dumps(policy or {}),
                           quotas=_json.dumps(quotas or {}), created_at=_now())
                s.add(t)
            else:
                if settings is not None:
                    t.settings = _json.dumps(settings)
                if policy is not None:
                    t.policy = _json.dumps(policy)
                if quotas is not None:
                    t.quotas = _json.dumps(quotas)
            s.commit()
            return t.id

    def get_tenant(self, name: str) -> dict | None:
        import json as _json

        from .db import Tenant
        with self.session() as s:
            t = s.execute(select(Tenant).where(
                Tenant.name == name)).scalar_one_or_none()
            if t is None:
                return None
            return {"id": t.id, "name": t.name,
                    "settings": _json.loads(t.settings or "{}"),
                    "policy": _json.loads(t.policy or "{}"),
                    "quotas": _json.loads(t.quotas or "{}")}

    def record_usage(self, tenant_id: int, metric: str, value: float) -> None:
        from .db import TenantUsage
        with self.session() as s:
            s.add(TenantUsage(tenant_id=tenant_id, metric=metric, value=value,
                              ts=_now()))
            s.commit()

    def usage(self, tenant_id: int) -> dict:
        from .db import TenantUsage
        with self.session() as s:
            rows = s.execute(select(TenantUsage).where(
                TenantUsage.tenant_id == tenant_id)).scalars().all()
            agg: dict[str, float] = {}
            for r in rows:
                agg[r.metric] = agg.get(r.metric, 0.0) + r.value
            return agg

    # ---- Phase 7: fingerprint history ----
    def record_fp_history(self, service: str, action: str,
                          version: str = "1.0", detail: str = "") -> None:
        from .db import FingerprintHistory
        with self.session() as s:
            s.add(FingerprintHistory(service=service, action=action,
                                     version=version, detail=detail,
                                     created_at=_now()))
            s.commit()

    def fp_history(self, service: str | None = None,
                   limit: int = 100) -> list[dict]:
        from .db import FingerprintHistory
        with self.session() as s:
            stmt = select(FingerprintHistory).order_by(
                FingerprintHistory.id.desc()).limit(limit)
            if service:
                stmt = select(FingerprintHistory).where(
                    FingerprintHistory.service == service
                ).order_by(FingerprintHistory.id.desc()).limit(limit)
            return [{"id": h.id, "service": h.service, "version": h.version,
                     "action": h.action, "detail": h.detail,
                     "created_at": h.created_at}
                    for h in s.execute(stmt).scalars().all()]

    # ---- Phase 7: alert rules ----
    def upsert_alert_rule(self, name: str, condition: dict | None = None,
                          severity: str = "medium", group: str = "default",
                          dedup_key: str = "", owner: str | None = None) -> int:
        import json as _json

        from .db import AlertRule
        with self.session() as s:
            r = s.execute(select(AlertRule).where(
                AlertRule.name == name)).scalar_one_or_none()
            if r is None:
                r = AlertRule(name=name, condition=_json.dumps(condition or {}),
                              severity=severity, group=group,
                              dedup_key=dedup_key, owner=owner,
                              created_at=_now())
                s.add(r)
            else:
                r.condition = _json.dumps(condition or {})
                r.severity = severity
                r.group = group
                r.dedup_key = dedup_key
                r.owner = owner
            s.commit()
            return r.id

    def list_alert_rules(self) -> list[dict]:
        import json as _json

        from .db import AlertRule
        with self.session() as s:
            rows = s.execute(select(AlertRule)).scalars().all()
            return [{"id": r.id, "name": r.name,
                     "condition": _json.loads(r.condition or "{}"),
                     "severity": r.severity, "suppressed": r.suppressed,
                     "group": r.group, "dedup_key": r.dedup_key,
                     "owner": r.owner} for r in rows]

    def set_alert_rule_suppressed(self, name: str, suppressed: bool) -> None:
        from .db import AlertRule
        with self.session() as s:
            r = s.execute(select(AlertRule).where(
                AlertRule.name == name)).scalar_one_or_none()
            if r:
                r.suppressed = suppressed
                s.commit()


    # ---- Phase 8: distributed tasks / scheduler ----
    def enqueue_task(self, name: str, payload: dict | None = None, queue: str = "default",
                     priority: int = 0, max_attempts: int = 3,
                     run_at: str | None = None) -> int:
        import json as _json
        with self.session() as s:
            t = Task(name=name, queue=queue, payload=_json.dumps(payload or {}),
                     status="queued", priority=priority, max_attempts=max_attempts,
                     run_at=run_at or _now())
            s.add(t)
            s.commit()
            return t.id

    def claim_task(self, worker: str, queue: str = "default") -> dict | None:
        import json as _json
        with self.session() as s:
            now = _now()
            pick = (select(Task.id)
                    .where(Task.status == "queued", Task.queue == queue,
                           Task.run_at <= now)
                    .order_by(Task.priority.desc(),
                              Task.created_at.asc()).limit(1).scalar_subquery())
            t = s.execute(
                update(Task)
                .where(Task.id == pick, Task.status == "queued")
                .values(status="running", worker=worker,
                        attempts=Task.attempts + 1,
                        updated_at=now, heartbeat_at=now)
                .returning(Task)).scalars().first()
            if not t:
                return None
            s.add(TaskRun(task_id=t.id, worker=worker, status="started"))
            s.commit()
            return {"id": t.id, "name": t.name, "queue": t.queue,
                    "payload": _json.loads(t.payload or "{}"),
                    "attempt": t.attempts, "max_attempts": t.max_attempts}

    def heartbeat_task(self, task_id: int, worker: str | None = None) -> bool:
        """Renew a running task's lease. With ``worker`` given, only the
        current lease owner may renew; returns False otherwise."""
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t or t.status != "running":
                return False
            if worker is not None and t.worker != worker:
                return False
            t.heartbeat_at = _now()
            t.updated_at = t.heartbeat_at
            s.commit()
            return True

    def reclaim_stale_tasks(self, lease_seconds: int = 300,
                            queue: str | None = None,
                            dry_run: bool = False) -> int:
        """Requeue (or dead-letter) running tasks whose lease expired.

        A task is stale when its last heartbeat is older than
        ``lease_seconds``. Tasks with attempts remaining return to the
        queue; exhausted tasks become dead-letter. Returns the number
        reclaimed (or that would be reclaimed with ``dry_run``)."""
        from datetime import UTC, datetime, timedelta

        def _parse(ts):
            try:
                return datetime.fromisoformat(ts) if ts else None
            except ValueError:
                return None

        cutoff = (datetime.now(UTC)
                  - timedelta(seconds=max(1, int(lease_seconds))))
        with self.session() as s:
            q = select(Task).where(Task.status == "running")
            if queue:
                q = q.where(Task.queue == queue)
            stale = []
            for t in s.execute(q).scalars().all():
                hb = _parse(t.heartbeat_at or t.updated_at)
                if hb is not None and hb.tzinfo is None:
                    hb = hb.replace(tzinfo=UTC)
                if hb is None or hb < cutoff:
                    stale.append(t)
            if dry_run:
                return len(stale)
            for t in stale:
                run = s.execute(select(TaskRun).where(
                    TaskRun.task_id == t.id,
                    TaskRun.status == "started").order_by(
                        TaskRun.id.desc())).scalars().first()
                if run:
                    run.status = "failed"
                    run.finished_at = _now()
                    run.error = "lease expired"
                t.error = "lease expired"
                t.updated_at = _now()
                if t.attempts < t.max_attempts:
                    t.status = "queued"
                    t.worker = None
                else:
                    t.status = "dead"
            s.commit()
            return len(stale)

    def is_postgres(self) -> bool:
        """True when the backing engine is PostgreSQL."""
        try:
            return self.engine.dialect.name in ("postgresql", "postgres")
        except Exception:
            return False

    def complete_task(self, task_id: int, result: dict | None = None) -> None:
        import json as _json
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t:
                return
            t.status = "done"
            t.result = _json.dumps(result or {})
            t.updated_at = _now()
            run = s.execute(select(TaskRun).where(
                TaskRun.task_id == task_id,
                TaskRun.status == "started").order_by(TaskRun.id.desc())).scalars().first()
            if run:
                run.status = "done"
                run.finished_at = _now()
            s.commit()

    def fail_task(self, task_id: int, error: str, retry: bool = True) -> None:
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t:
                return
            t.error = error[:4000]
            t.updated_at = _now()
            run = s.execute(select(TaskRun).where(
                TaskRun.task_id == task_id,
                TaskRun.status == "started").order_by(TaskRun.id.desc())).scalars().first()
            if run:
                run.status = "failed"
                run.finished_at = _now()
                run.error = error[:4000]
            if retry and t.attempts < t.max_attempts:
                t.status = "queued"
                t.worker = None
            else:
                t.status = "dead" if t.attempts >= t.max_attempts else "failed"
            s.commit()

    def task_status(self, task_id: int) -> dict | None:
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t:
                return None
            return {"id": t.id, "name": t.name, "status": t.status,
                    "attempts": t.attempts, "max_attempts": t.max_attempts,
                    "queue": t.queue, "result": t.result, "error": t.error}

    def set_task_status(self, task_id: int, status: str) -> bool:
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t:
                return False
            t.status = status
            t.updated_at = _now()
            if status == "queued":
                t.worker = None
            s.commit()
            return True

    def task_stats(self) -> dict:
        with self.session() as s:
            rows = s.execute(select(Task.status, func.count()).group_by(
                Task.status)).all()
            return {status: count for status, count in rows}

    def cancel_task(self, task_id: int, reason: str = "") -> bool:
        """Cancel a queued/running task (persisted). Returns True if changed."""
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t or t.status in ("done", "dead", "cancelled"):
                return False
            t.status = "cancelled"
            if reason:
                t.error = reason[:4000]
            t.worker = None
            t.updated_at = _now()
            run = s.execute(select(TaskRun).where(
                TaskRun.task_id == task_id,
                TaskRun.status == "started").order_by(TaskRun.id.desc())).scalars().first()
            if run:
                run.status = "cancelled"
                run.finished_at = _now()
            s.commit()
            return True

    def list_dead_tasks(self, queue: str | None = None,
                        limit: int = 100) -> list[dict]:
        """List dead-letter tasks (exhausted retries), newest first."""
        with self.session() as s:
            q = select(Task).where(Task.status == "dead")
            if queue:
                q = q.where(Task.queue == queue)
            rows = s.execute(q.order_by(Task.updated_at.desc()).limit(
                limit)).scalars().all()
            return [{"id": t.id, "name": t.name, "queue": t.queue,
                     "attempts": t.attempts, "max_attempts": t.max_attempts,
                     "error": t.error, "updated_at": t.updated_at}
                    for t in rows]

    def requeue_task(self, task_id: int) -> bool:
        """Replay a dead-letter task by returning it to the queued state."""
        with self.session() as s:
            t = s.get(Task, task_id)
            if not t or t.status != "dead":
                return False
            t.status = "queued"
            t.attempts = 0
            t.worker = None
            t.updated_at = _now()
            s.commit()
            return True

    def add_schedule(self, name: str, cron: str, task_name: str,
                     payload: dict | None = None, next_run: str | None = None) -> int:
        import json as _json
        with self.session() as s:
            sch = Schedule(name=name, cron=cron, task_name=task_name,
                           payload=_json.dumps(payload or {}), enabled=True,
                           next_run=next_run)
            s.add(sch)
            s.commit()
            return sch.id

    def list_schedules(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Schedule)).scalars().all()
            return [{"id": r.id, "name": r.name, "cron": r.cron,
                     "task_name": r.task_name, "enabled": r.enabled,
                     "last_run": r.last_run, "next_run": r.next_run}
                    for r in rows]

    def set_schedule_enabled(self, name: str, enabled: bool) -> None:
        with self.session() as s:
            r = s.execute(select(Schedule).where(
                Schedule.name == name)).scalar_one_or_none()
            if r:
                r.enabled = enabled
                s.commit()

    def mark_schedule_run(self, name: str, next_run: str | None) -> None:
        with self.session() as s:
            r = s.execute(select(Schedule).where(
                Schedule.name == name)).scalar_one_or_none()
            if r:
                r.last_run = _now()
                r.next_run = next_run
                s.commit()

    def get_schedule(self, name: str) -> dict | None:
        with self.session() as s:
            r = s.execute(select(Schedule).where(
                Schedule.name == name)).scalar_one_or_none()
            if not r:
                return None
            import json as _json
            return {"id": r.id, "name": r.name, "cron": r.cron,
                    "task_name": r.task_name,
                    "payload": _json.loads(r.payload or "{}"),
                    "enabled": r.enabled, "last_run": r.last_run,
                    "next_run": r.next_run}

    def delete_schedule(self, name: str) -> bool:
        with self.session() as s:
            r = s.execute(select(Schedule).where(
                Schedule.name == name)).scalar_one_or_none()
            if not r:
                return False
            s.delete(r)
            s.commit()
            return True

    def due_schedules(self, now_iso: str | None = None) -> list[dict]:
        """Enabled schedules whose next_run is due (null next_run = due now)."""
        now = now_iso or _now()
        with self.session() as s:
            rows = s.execute(select(Schedule).where(
                Schedule.enabled.is_(True))).scalars().all()
            out = []
            for r in rows:
                if r.next_run is None or r.next_run <= now:
                    import json as _json
                    out.append({"id": r.id, "name": r.name,
                                "task_name": r.task_name,
                                "cron": r.cron,
                                "payload": _json.loads(r.payload or "{}"),
                                "next_run": r.next_run})
            return out

    # ---- Phase 8: SSO / WebAuthn ----
    def set_sso_config(self, provider: str, kind: str, config: dict) -> int:
        import json as _json
        with self.session() as s:
            r = s.execute(select(SsoConfig).where(
                SsoConfig.provider == provider)).scalar_one_or_none()
            if r:
                r.kind = kind
                r.config = _json.dumps(config)
                s.commit()
                return r.id
            r = SsoConfig(provider=provider, kind=kind,
                          config=_json.dumps(config), enabled=True)
            s.add(r)
            s.commit()
            return r.id

    def get_sso_config(self, provider: str) -> dict | None:
        import json as _json
        with self.session() as s:
            r = s.execute(select(SsoConfig).where(
                SsoConfig.provider == provider)).scalar_one_or_none()
            if not r:
                return None
            return {"provider": r.provider, "kind": r.kind,
                    "config": _json.loads(r.config or "{}"),
                    "enabled": r.enabled}

    def list_sso_configs(self) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(SsoConfig)).scalars().all()
            return [{"provider": r.provider, "kind": r.kind,
                     "enabled": r.enabled} for r in rows]

    def add_webauthn_credential(self, username: str, credential_id: str,
                                public_key: str = "", counter: int = 0) -> int:
        with self.session() as s:
            c = WebAuthnCredential(username=username, credential_id=credential_id,
                                   public_key=public_key, counter=counter)
            s.add(c)
            s.commit()
            return c.id

    def list_webauthn_credentials(self, username: str) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(WebAuthnCredential).where(
                WebAuthnCredential.username == username)).scalars().all()
            return [{"id": r.id, "credential_id": r.credential_id,
                     "counter": r.counter} for r in rows]

    def delete_webauthn_credential(self, credential_id: str) -> None:
        with self.session() as s:
            r = s.execute(select(WebAuthnCredential).where(
                WebAuthnCredential.credential_id == credential_id)).scalar_one_or_none()
            if r:
                s.delete(r)
                s.commit()

    # ---- Phase 8: intel cache ----
    def cache_intel(self, host: str, source: str, data: dict) -> None:
        import json as _json
        with self.session() as s:
            r = s.execute(select(IntelCache).where(
                IntelCache.host == host,
                IntelCache.source == source)).scalar_one_or_none()
            if r:
                r.data = _json.dumps(data)
                r.fetched_at = _now()
            else:
                s.add(IntelCache(host=host, source=source,
                                 data=_json.dumps(data)))
            s.commit()

    def enable_sqlite_pragmas(self) -> dict:
        """Enable WAL + performance pragmas for SQLite (no-op on servers)."""
        if "://" in self.path and not self.path.startswith("sqlite"):
            return {"applied": False, "engine": "server"}
        from sqlalchemy import text
        pragmas = {"journal_mode": "WAL", "synchronous": "NORMAL",
                   "temp_store": "MEMORY", "foreign_keys": "ON"}
        with self.engine.begin() as conn:
            for k, v in pragmas.items():
                with contextlib.suppress(Exception):
                    conn.execute(text(f"PRAGMA {k}={v}"))
        return {"applied": True, "engine": "sqlite", "pragmas": pragmas}

    def bulk_add_subdomains(self, records: list[dict]) -> int:
        """Insert/upsert many subdomain rows in one transaction."""
        if not records:
            return 0
        with self.session() as s:
            existing = {h for (h,) in s.execute(
                select(Subdomain.host)).all()}
            to_add = []
            for r in records:
                host = r.get("subdomain") or r.get("host")
                if not host or host in existing:
                    continue
                existing.add(host)
                to_add.append(Subdomain(
                    domain_id=r.get("domain_id", 1), host=host,
                    cname_chain=json.dumps(r.get("cname_chain", [])),
                    service=r.get("matched_service") or r.get("service"),
                    status=r.get("status", "no_fingerprint_match"),
                    severity=(r.get("risk") or {}).get("severity", "informational"),
                    provider=r.get("provider")))
            s.add_all(to_add)
            s.commit()
            return len(to_add)

    def clear_intel(self, host: str | None = None, source: str | None = None) -> int:
        with self.session() as s:
            q = select(IntelCache)
            if host is not None:
                q = q.where(IntelCache.host == host)
            if source is not None:
                q = q.where(IntelCache.source == source)
            rows = s.execute(q).scalars().all()
            for r in rows:
                s.delete(r)
            s.commit()
            return len(rows)

    def get_intel(self, host: str, source: str) -> dict | None:
        import json as _json
        with self.session() as s:
            r = s.execute(select(IntelCache).where(
                IntelCache.host == host,
                IntelCache.source == source)).scalar_one_or_none()
            if not r:
                return None
            return {"data": _json.loads(r.data or "{}"),
                    "fetched_at": r.fetched_at}

    def record_vuln_candidate(self, program_id: int, vuln_class: str,
                              location: str = "", rule: str = "",
                              confidence: str = "low",
                              status: str = "candidate",
                              asset_id: int | None = None) -> int:
        with self.session() as s:
            row = VulnCandidate(program_id=program_id, asset_id=asset_id,
                                vuln_class=vuln_class, location=location,
                                rule=rule, confidence=confidence, status=status)
            s.add(row)
            s.commit()
            return row.id

    def list_vuln_candidates(self, program_id: int,
                             vuln_class: str | None = None,
                             status: str | None = None,
                             limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(VulnCandidate).where(
                VulnCandidate.program_id == program_id)
            if vuln_class:
                stmt = stmt.where(VulnCandidate.vuln_class == vuln_class)
            if status:
                stmt = stmt.where(VulnCandidate.status == status)
            rows = s.execute(stmt.order_by(VulnCandidate.id.desc())
                             .limit(limit)).scalars().all()
            return [self._vuln_candidate_row(r) for r in rows]

    def get_vuln_candidate(self, program_id: int,
                           candidate_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(VulnCandidate).where(
                VulnCandidate.program_id == program_id,
                VulnCandidate.id == candidate_id)).scalar_one_or_none()
            return self._vuln_candidate_row(row) if row else None

    @staticmethod
    def _vuln_candidate_row(row: VulnCandidate) -> dict:
        return {"id": row.id, "program_id": row.program_id,
                "asset_id": row.asset_id, "class": row.vuln_class,
                "location": row.location, "rule": row.rule,
                "confidence": row.confidence, "status": row.status,
                "created_at": row.created_at}

    def record_vuln_payload(self, candidate_id: int, payload_id: str,
                            context: str, result: dict | None = None) -> int:
        with self.session() as s:
            row = VulnPayload(candidate_id=candidate_id, payload_id=payload_id,
                              context=context,
                              result=json.dumps(result or {},
                                                default=str)[:20000])
            s.add(row)
            s.commit()
            return row.id

    def list_vuln_payloads(self, candidate_id: int,
                           limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(VulnPayload).where(
                VulnPayload.candidate_id == candidate_id)
                .order_by(VulnPayload.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "candidate_id": r.candidate_id,
                     "payload_id": r.payload_id, "context": r.context,
                     "result": json.loads(r.result or "{}"),
                     "created_at": r.created_at} for r in rows]

    def record_vuln_evidence(self, candidate_id: int,
                             evidence_id: str) -> int:
        with self.session() as s:
            row = VulnEvidence(candidate_id=candidate_id,
                               evidence_id=evidence_id)
            s.add(row)
            s.commit()
            return row.id

    def list_vuln_evidence(self, candidate_id: int,
                           limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(VulnEvidence).where(
                VulnEvidence.candidate_id == candidate_id)
                .order_by(VulnEvidence.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "candidate_id": r.candidate_id,
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    # ---- validation engine (spec 12) --------------------------------------

    def create_validation(self, program_id: int, candidate_id: int,
                          status: str = "running") -> int:
        with self.session() as s:
            row = Validation(program_id=program_id, candidate_id=candidate_id,
                             status=status, attempts=0, confidence=0.0,
                             started_at=_now())
            s.add(row)
            s.commit()
            return row.id

    def update_validation(self, validation_id: int, *, status: str | None = None,
                          attempts: int | None = None,
                          confidence: float | None = None) -> dict | None:
        with self.session() as s:
            row = s.get(Validation, validation_id)
            if not row:
                return None
            if status is not None:
                row.status = status
            if attempts is not None:
                row.attempts = int(attempts)
            if confidence is not None:
                row.confidence = float(confidence)
            row.finished_at = _now()
            s.commit()
            return {"id": row.id, "program_id": row.program_id,
                    "candidate_id": row.candidate_id, "status": row.status,
                    "attempts": row.attempts, "confidence": row.confidence,
                    "started_at": row.started_at,
                    "finished_at": row.finished_at}

    def get_validation(self, program_id: int,
                       validation_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(Validation).where(
                Validation.program_id == program_id,
                Validation.id == validation_id)).scalar_one_or_none()
            if not row:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "candidate_id": row.candidate_id, "status": row.status,
                    "attempts": row.attempts, "confidence": row.confidence,
                    "started_at": row.started_at,
                    "finished_at": row.finished_at}

    def get_validation_for_candidate(self, program_id: int,
                                     candidate_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(Validation).where(
                Validation.program_id == program_id,
                Validation.candidate_id == candidate_id)
                .order_by(Validation.id.desc())).scalars().first()
            if not row:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "candidate_id": row.candidate_id, "status": row.status,
                    "attempts": row.attempts, "confidence": row.confidence,
                    "started_at": row.started_at,
                    "finished_at": row.finished_at}

    def list_validations(self, program_id: int, status: str | None = None,
                         limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(Validation).where(Validation.program_id == program_id)
            if status:
                stmt = stmt.where(Validation.status == status)
            rows = s.execute(stmt.order_by(Validation.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "candidate_id": r.candidate_id, "status": r.status,
                     "attempts": r.attempts, "confidence": r.confidence,
                     "started_at": r.started_at,
                     "finished_at": r.finished_at} for r in rows]

    def record_validation_run(self, validation_id: int, request_hash: str,
                              response_hash: str,
                              result: dict | None = None) -> int:
        with self.session() as s:
            row = ValidationRun(
                validation_id=validation_id, request_hash=request_hash,
                response_hash=response_hash,
                result=json.dumps(result or {}, default=str)[:20000])
            s.add(row)
            s.commit()
            return row.id

    def list_validation_runs(self, validation_id: int,
                             limit: int = 200) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(ValidationRun).where(
                ValidationRun.validation_id == validation_id)
                .order_by(ValidationRun.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "validation_id": r.validation_id,
                     "request_hash": r.request_hash,
                     "response_hash": r.response_hash,
                     "result": json.loads(r.result or "{}"),
                     "created_at": r.created_at} for r in rows]

    def link_finding(self, candidate_id: int, finding_id: int) -> int:
        with self.session() as s:
            existing = s.execute(select(FindingLink).where(
                FindingLink.candidate_id == candidate_id,
                FindingLink.finding_id == finding_id)).scalar_one_or_none()
            if existing:
                return existing.id
            row = FindingLink(candidate_id=candidate_id, finding_id=finding_id)
            s.add(row)
            s.commit()
            return row.id

    def list_finding_links(self, program_id: int,
                           candidate_id: int | None = None,
                           limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(FindingLink).join(
                VulnCandidate, VulnCandidate.id == FindingLink.candidate_id
            ).where(VulnCandidate.program_id == program_id)
            if candidate_id is not None:
                stmt = stmt.where(FindingLink.candidate_id == candidate_id)
            rows = s.execute(stmt.order_by(FindingLink.id.desc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "candidate_id": r.candidate_id,
                     "finding_id": r.finding_id,
                     "created_at": r.created_at} for r in rows]

    def ensure_validation_scan(self, program_id: int) -> int:
        with self.session() as s:
            root = f"__validation__/{program_id}"
            dom = s.execute(select(Domain).where(
                Domain.root == root)).scalar_one_or_none()
            if dom is None:
                dom = Domain(root=root)
                s.add(dom)
                s.commit()
            scan = s.execute(select(Scan).where(
                Scan.domain_id == dom.id,
                Scan.program_id == program_id)).scalar_one_or_none()
            if scan is None:
                scan = Scan(domain_id=dom.id, program_id=program_id,
                            started_at=_now(), finished_at=_now(), total=0,
                            confirmed=0, manual=0, elapsed=0.0)
                s.add(scan)
                s.commit()
            return scan.id

    def record_validation_finding(self, program_id: int, candidate: dict,
                                  evidence_id: str,
                                  confidence: float = 0.0) -> int:
        scan_id = self.ensure_validation_scan(program_id)
        location = str(candidate.get("location") or "validation")
        with self.session() as s:
            finding = Finding(
                scan_id=scan_id, program_id=program_id, subdomain=location,
                service=None, target=location, status="confirmed",
                severity="medium", confidence=str(int(confidence)),
                evidence=(evidence_id or "")[:4000])
            s.add(finding)
            s.commit()
            return finding.id

    def update_candidate_status(self, candidate_id: int, status: str) -> None:
        with self.session() as s:
            row = s.get(VulnCandidate, candidate_id)
            if row:
                row.status = status
                s.commit()

    def create_browser_session(self, program_id: int,
                               profile_id: int | None = None,
                               storage_state: str = "") -> int:
        with self.session() as s:
            row = BrowserSession(program_id=program_id, profile_id=profile_id,
                                 storage_state=storage_state or "")
            s.add(row)
            s.commit()
            return row.id

    def list_browser_sessions(self, program_id: int,
                              limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(BrowserSession).where(
                BrowserSession.program_id == program_id)
                .order_by(BrowserSession.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id,
                     "profile_id": r.profile_id,
                     "has_storage_state": bool(r.storage_state),
                     "created_at": r.created_at} for r in rows]

    def get_browser_session(self, program_id: int,
                            session_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(BrowserSession).where(
                BrowserSession.program_id == program_id,
                BrowserSession.id == session_id)).scalar_one_or_none()
            if not row:
                return None
            return {"id": row.id, "program_id": row.program_id,
                    "profile_id": row.profile_id,
                    "storage_state": row.storage_state,
                    "created_at": row.created_at}

    def create_browser_run(self, session_id: int,
                           workflow_id: int | None = None,
                           status: str = "running") -> int:
        with self.session() as s:
            row = BrowserRun(session_id=session_id, workflow_id=workflow_id,
                             status=status)
            s.add(row)
            s.commit()
            return row.id

    def finish_browser_run(self, run_id: int, status: str) -> None:
        with self.session() as s:
            row = s.get(BrowserRun, run_id)
            if row:
                row.status = status
                row.finished_at = _now()
                s.commit()

    def list_browser_runs(self, program_id: int,
                          limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(
                select(BrowserRun).join(
                    BrowserSession,
                    BrowserRun.session_id == BrowserSession.id)
                .where(BrowserSession.program_id == program_id)
                .order_by(BrowserRun.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "session_id": r.session_id,
                     "workflow_id": r.workflow_id, "status": r.status,
                     "started_at": r.started_at,
                     "finished_at": r.finished_at} for r in rows]

    def get_browser_run(self, run_id: int) -> dict | None:
        with self.session() as s:
            row = s.get(BrowserRun, run_id)
            if not row:
                return None
            return {"id": row.id, "session_id": row.session_id,
                    "workflow_id": row.workflow_id, "status": row.status,
                    "started_at": row.started_at,
                    "finished_at": row.finished_at}

    def record_browser_event(self, run_id: int, kind: str,
                             payload: dict | None = None,
                             evidence_id: str = "") -> int:
        with self.session() as s:
            row = BrowserEvent(run_id=run_id, kind=kind, evidence_id=evidence_id,
                               payload=json.dumps(payload or {},
                                                  default=str)[:20000])
            s.add(row)
            s.commit()
            return row.id

    def list_browser_events(self, run_id: int, kind: str | None = None,
                            limit: int = 500) -> list[dict]:
        with self.session() as s:
            stmt = select(BrowserEvent).where(BrowserEvent.run_id == run_id)
            if kind:
                stmt = stmt.where(BrowserEvent.kind == kind)
            rows = s.execute(stmt.order_by(BrowserEvent.id.asc())
                             .limit(limit)).scalars().all()
            return [{"id": r.id, "run_id": r.run_id, "kind": r.kind,
                     "payload": json.loads(r.payload or "{}"),
                     "evidence_id": r.evidence_id,
                     "created_at": r.created_at} for r in rows]

    def create_workflow(self, program_id: int, name: str,
                        steps: list | None = None) -> int:
        with self.session() as s:
            row = Workflow(program_id=program_id, name=name,
                           steps=json.dumps(steps or [], default=str)[:200000])
            s.add(row)
            s.commit()
            return row.id

    def list_workflows(self, program_id: int,
                       limit: int = 100) -> list[dict]:
        with self.session() as s:
            rows = s.execute(select(Workflow).where(
                Workflow.program_id == program_id)
                .order_by(Workflow.id.desc()).limit(limit)).scalars().all()
            return [{"id": r.id, "program_id": r.program_id, "name": r.name,
                     "steps": json.loads(r.steps or "[]"),
                     "created_at": r.created_at} for r in rows]

    def get_workflow(self, program_id: int,
                     workflow_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(Workflow).where(
                Workflow.program_id == program_id,
                Workflow.id == workflow_id)).scalar_one_or_none()
            if not row:
                return None
            return {"id": row.id, "program_id": row.program_id,
                     "name": row.name,
                     "steps": json.loads(row.steps or "[]"),
                     "created_at": row.created_at}

    # ---- vulnerability chains -------------------------------------------------

    def create_vuln_chain(self, program_id: int, name: str, description: str = "",
                          finding_ids: list | None = None, preconditions: list | None = None,
                          postconditions: list | None = None, metadata: dict | None = None) -> int:
        with self.session() as s:
            row = VulnChain(
                program_id=program_id, name=name, description=description,
                finding_ids=json.dumps(finding_ids or []),
                preconditions=json.dumps(preconditions or []),
                postconditions=json.dumps(postconditions or []),
                cvss_aggregate="{}", blast_radius="{}", status="discovered",
                evidence_ids="[]", metadata=json.dumps(metadata or {}),
                created_at=_now(), updated_at=_now()
            )
            s.add(row)
            s.commit()
            return row.id

    def add_vuln_chain_step(self, chain_id: int, finding_id: int, name: str,
                            description: str = "", preconditions: list | None = None,
                            postconditions: list | None = None, cvss_vector: str = "",
                            cvss_score: float = 0.0, evidence_ids: list | None = None,
                            order: int | None = None) -> int:
        with self.session() as s:
            if order is None:
                max_order = s.execute(select(func.max(VulnChainStep.order)).where(
                    VulnChainStep.chain_id == chain_id)).scalar() or 0
                order = max_order + 1

            row = VulnChainStep(
                chain_id=chain_id, finding_id=finding_id, name=name,
                description=description,
                preconditions=json.dumps(preconditions or []),
                postconditions=json.dumps(postconditions or []),
                cvss_vector=cvss_vector, cvss_score=cvss_score,
                evidence_ids=json.dumps(evidence_ids or []), order=order
            )
            s.add(row)
            s.commit()
            return row.id

    def get_vuln_chain(self, program_id: int, chain_id: int) -> dict | None:
        with self.session() as s:
            row = s.execute(select(VulnChain).where(
                VulnChain.program_id == program_id,
                VulnChain.id == chain_id)).scalar_one_or_none()
            if not row:
                return None
            steps = s.execute(select(VulnChainStep).where(
                VulnChainStep.chain_id == chain_id).order_by(VulnChainStep.order)).scalars().all()
            return {
                "id": row.id, "program_id": row.program_id, "name": row.name,
                "description": row.description,
                "finding_ids": json.loads(row.finding_ids or "[]"),
                "preconditions": json.loads(row.preconditions or "[]"),
                "postconditions": json.loads(row.postconditions or "[]"),
                "cvss_aggregate": json.loads(row.cvss_aggregate or "{}"),
                "blast_radius": json.loads(row.blast_radius or "{}"),
                "status": row.status, "validated_at": row.validated_at,
                "evidence_ids": json.loads(row.evidence_ids or "[]"),
                "metadata": json.loads(row.metadata or "{}"),
                "created_at": row.created_at, "updated_at": row.updated_at,
                "steps": [{
                    "id": st.id, "finding_id": st.finding_id, "name": st.name,
                    "description": st.description,
                    "preconditions": json.loads(st.preconditions or "[]"),
                    "postconditions": json.loads(st.postconditions or "[]"),
                    "cvss_vector": st.cvss_vector, "cvss_score": st.cvss_score,
                    "evidence_ids": json.loads(st.evidence_ids or "[]"),
                    "order": st.order,
                } for st in steps]
            }

    def list_vuln_chains(self, program_id: int, status: str | None = None,
                         limit: int = 200) -> list[dict]:
        with self.session() as s:
            stmt = select(VulnChain).where(VulnChain.program_id == program_id)
            if status:
                stmt = stmt.where(VulnChain.status == status)
            rows = s.execute(stmt.order_by(VulnChain.id.desc()).limit(limit)).scalars().all()
            return [{
                "id": r.id, "program_id": r.program_id, "name": r.name,
                "description": r.description, "status": r.status,
                "finding_ids": json.loads(r.finding_ids or "[]"),
                "cvss_aggregate": json.loads(r.cvss_aggregate or "{}"),
                "created_at": r.created_at, "updated_at": r.updated_at,
            } for r in rows]

    def update_vuln_chain(self, program_id: int, chain_id: int,
                          status: str | None = None, cvss_aggregate: dict | None = None,
                          blast_radius: dict | None = None, metadata: dict | None = None) -> bool:
        with self.session() as s:
            row = s.execute(select(VulnChain).where(
                VulnChain.program_id == program_id,
                VulnChain.id == chain_id)).scalar_one_or_none()
            if not row:
                return False
            if status is not None:
                row.status = status
            if cvss_aggregate is not None:
                row.cvss_aggregate = json.dumps(cvss_aggregate)
            if blast_radius is not None:
                row.blast_radius = json.dumps(blast_radius)
            if metadata is not None:
                row.metadata = json.dumps(metadata)
            row.updated_at = _now()
            if status == "validated":
                row.validated_at = _now()
            s.commit()
            return True

    def delete_vuln_chain(self, program_id: int, chain_id: int) -> bool:
        with self.session() as s:
            # Delete steps first
            s.execute(delete(VulnChainStep).where(VulnChainStep.chain_id == chain_id))
            # Delete chain
            row = s.execute(select(VulnChain).where(
                VulnChain.program_id == program_id,
                VulnChain.id == chain_id)).scalar_one_or_none()
            if not row:
                return False
            s.delete(row)
            s.commit()
            return True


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