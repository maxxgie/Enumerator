"""Declarative SQLAlchemy models for Enumerator.

Split from scanner/core/db.py; the Database class and migrations
remain there. Import models from scanner.core.db (facade) or here.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
)

__all__ = [
    'AccessTest',
    'ActionProposal',
    'Alert',
    'AlertRule',
    'AnalyticsDaily',
    'AnalyticsSeverity',
    'AnalyticsTech',
    'ApiEndpoint',
    'ApiGraphQL',
    'ApiKeyMeta',
    'ApiSpec',
    'ApiTest',
    'Application',
    'AssetHistory',
    'AssetRelation',
    'AssetTag',
    'AssetTimeline',
    'AttackPath',
    'AttackPathEdge',
    'AttackPathNode',
    'AuthFlow',
    'AuthObservation',
    'AuthProfile',
    'AuthSession',
    'AutoSchedule',
    'AutoWorkflow',
    'AutoWorkflowRun',
    'AutoWorkflowStep',
    'BannerEvidence',
    'Base',
    'BaselineCapture',
    'BrowserEvent',
    'BrowserRun',
    'BrowserSession',
    'CertRecord',
    'CheckResult',
    'CrawlForm',
    'CrawlJob',
    'CrawlParam',
    'CrawlSession',
    'CrawlUrl',
    'DnsCache',
    'DnsRecord',
    'Domain',
    'DomainMetadata',
    'EmailInfrastructure',
    'Endpoint',
    'EndpointProfile',
    'EntityResolution',
    'EvasionProfile',
    'Evidence',
    'EvidenceAttachment',
    'EvidenceChain',
    'EvidenceLink',
    'EvidenceRecord',
    'Execution',
    'ExecutionNode',
    'FaviconFingerprint',
    'Finding',
    'FindingComment',
    'FindingCorrelation',
    'FindingEvent',
    'FindingEvidence',
    'FindingLink',
    'FindingReport',
    'Fingerprint',
    'FingerprintHistory',
    'GraphEdge',
    'GraphNode',
    'GraphNodeSource',
    'HttpBaseline',
    'HttpDiff',
    'HttpObservation',
    'HuntPhase',
    'HuntSession',
    'IntelAsset',
    'IntelCache',
    'IntelChange',
    'IntelEvent',
    'IntelPipeline',
    'IntelRecord',
    'IntelRelationship',
    'IntelResearchNote',
    'IntelSnapshot',
    'IntelligenceRecord',
    'IntelligenceScore',
    'IpAsset',
    'IpInfo',
    'Job',
    'JsDomFinding',
    'JsEndpoint',
    'JsFile',
    'JsLibrary',
    'JsSecret',
    'JwtAnalysis',
    'KBAttachment',
    'KBEntry',
    'KBLink',
    'LearningRecord',
    'LegalHold',
    'LoginHistory',
    'MailSecurityFinding',
    'Membership',
    'Meta',
    'MobileApp',
    'MobileCertificate',
    'MobileComponent',
    'NetworkAsset',
    'NetworkExposure',
    'NetworkService',
    'NetworkTimeline',
    'Notification',
    'NotificationRecord',
    'OOBCallback',
    'OOBServer',
    'Org',
    'Organization',
    'Parameter',
    'ParameterIntel',
    'PasswordReset',
    'PermissionMap',
    'PortObservation',
    'PortScan',
    'Program',
    'ProgramAccessError',
    'ProgramHistory',
    'ProgramMember',
    'ProgramStatusError',
    'Project',
    'ReasoningDecision',
    'ReasoningRecord',
    'ReconResult',
    'ReconSource',
    'Report',
    'ReportMeta',
    'ReportTemplate',
    'RequestMutation',
    'ResearchNote',
    'ResearchRecommendation',
    'RobotsEntry',
    'Role',
    'Scan',
    'ScanAuthProfile',
    'ScanSchedule',
    'Schedule',
    'ScopeRule',
    'SecurityCheck',
    'SecurityCheckRun',
    'SecurityEvidence',
    'SecurityEvidenceAttachment',
    'SecurityFinding',
    'SecurityHypothesis',
    'SecurityRecommendation',
    'SecurityRule',
    'ServiceFingerprint',
    'ServiceVersion',
    'SessionState',
    'SitemapURL',
    'SsoConfig',
    'Subdomain',
    'Target',
    'Task',
    'TaskRun',
    'Team',
    'TechAsset',
    'TechHit',
    'TechRule',
    'TechSignature',
    'Technology',
    'TechnologyStack',
    'Tenant',
    'TenantUsage',
    'User',
    'Validation',
    'ValidationRun',
    'VulnCandidate',
    'VulnChain',
    'VulnChainStep',
    'VulnEvidence',
    'VulnPayload',
    'WebAuthnCredential',
    'WebParameter',
    'WebUrl',
    'WhoisHistory',
    'WhoisRecord',
    'WorkerNode',
    'Workflow',
    '_now',
]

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


class ExecutionEventRecord(Base):
    """Persisted buffered execution event with its canonical sequence."""
    __tablename__ = "execution_events"
    __table_args__ = (
        UniqueConstraint("run_id", "sequence",
                         name="uq_execution_event_run_seq"),
        Index("ix_execution_event_run_seq", "run_id", "sequence"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(String, nullable=False)
    engine_id: Mapped[str] = mapped_column(String, default="")
    sequence: Mapped[int] = mapped_column(Integer, nullable=False)
    kind: Mapped[str] = mapped_column(String, default="status")
    timestamp: Mapped[str] = mapped_column(String, default=_now)
    data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AutoSchedule(Base):
    __tablename__ = "auto_schedules"
    __table_args__ = (Index("ix_autosched_workflow", "workflow_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    workflow_id: Mapped[int] = mapped_column(Integer, nullable=False)
    cron: Mapped[str] = mapped_column(String, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    next_run: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)


class AutoScheduleRun(Base):
    __tablename__ = "auto_schedule_runs"
    __table_args__ = (Index("ix_autoschedrun_schedule", "schedule_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    schedule_id: Mapped[int] = mapped_column(Integer, nullable=False)
    workflow_id: Mapped[int] = mapped_column(Integer, nullable=False)
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str] = mapped_column(String, default="running")
    output: Mapped[str] = mapped_column(Text, default="{}")
    error: Mapped[str] = mapped_column(Text, default="")
    started_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)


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
    __table_args__ = (
        Index("ix_job_status", "status"),
        Index("ix_job_program", "program_id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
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
    __table_args__ = (
        Index("ix_task_status", "status"),
        Index("ix_task_program", "program_id"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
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
    run_id: Mapped[str] = mapped_column(String, default="")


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


class Execution(Base):
    """One AEK run: a compiled DAG of ExecutionNodes for a program/root."""
    __tablename__ = "executions"
    __table_args__ = (
        Index("ix_execution_program", "program_id"),
        Index("ix_execution_status", "status"),
        Index("ix_execution_created", "created_at"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    root: Mapped[str] = mapped_column(String, nullable=False)
    trigger: Mapped[str] = mapped_column(String, nullable=False)  # manual|schedule|reasoning|api
    status: Mapped[str] = mapped_column(String, default="pending")  # pending|running|completed|failed|cancelled
    config_snapshot: Mapped[str] = mapped_column(Text, default="{}")
    budget: Mapped[str] = mapped_column(Text, default="{}")
    parent_execution_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("executions.id"), nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class ExecutionNode(Base):
    """One schedulable unit inside an Execution (handler kind + typed inputs)."""
    __tablename__ = "execution_nodes"
    __table_args__ = (
        Index("ix_execution_node_execution", "execution_id"),
        Index("ix_execution_node_status", "status"),
        Index("ix_execution_node_heartbeat", "heartbeat_at"),
        UniqueConstraint("execution_id", "node_key", name="uq_execution_node_key"),
        UniqueConstraint("idempotency_key", name="uq_node_idempotency"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    execution_id: Mapped[int] = mapped_column(Integer, ForeignKey("executions.id"), nullable=False)
    task_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("tasks.id"), nullable=True)
    node_key: Mapped[str] = mapped_column(String, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    deps: Mapped[str] = mapped_column(Text, default="[]")
    input_ref: Mapped[str] = mapped_column(Text, default="{}")
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending")  # pending|ready|running|completed|failed|dead|blocked|cancelled
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    timeout_s: Mapped[int] = mapped_column(Integer, default=600)
    requires_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    concurrency_class: Mapped[str] = mapped_column(String, default="network")
    result: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    next_attempt_at: Mapped[str | None] = mapped_column(String, nullable=True)
    heartbeat_at: Mapped[str | None] = mapped_column(String, nullable=True)
    started_at: Mapped[str | None] = mapped_column(String, nullable=True)
    finished_at: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class ActionProposal(Base):
    """Reasoning-layer action awaiting the AEK PolicyGate disposition."""
    __tablename__ = "action_proposals"
    __table_args__ = (
        Index("ix_proposal_program", "program_id"),
        Index("ix_proposal_disposition", "disposition"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    execution_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("executions.id"), nullable=True)
    engine_kind: Mapped[str] = mapped_column(String, nullable=False)
    target_ref: Mapped[str] = mapped_column(Text, default="{}")
    hypothesis_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    est_cost: Mapped[str] = mapped_column(Text, default="{}")
    requires_authorized: Mapped[bool] = mapped_column(Boolean, default=False)
    disposition: Mapped[str] = mapped_column(String, default="pending")  # pending|recorded|approved|rejected|executed
    reason: Mapped[str] = mapped_column(Text, default="")
    decided_by: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    decided_at: Mapped[str | None] = mapped_column(String, nullable=True)


class GraphNode(Base):
    """Canonical graph entity: one merged node per real-world entity.

    ``kind`` vocabulary: host | url | ip | service | finding | evidence |
    technology | asset (free-form IntelAsset types allowed). ``key`` is the
    normalized identity within (program_id, kind); label/status/severity/
    confidence/extra_data merge across every legacy writer via GraphNodeSource
    provenance rows.
    """
    __tablename__ = "graph_nodes"
    __table_args__ = (
        UniqueConstraint("program_id", "kind", "key",
                         name="uq_graphnode_program_kind_key"),
        Index("ix_graphnode_program_kind", "program_id", "kind"),
        Index("ix_graphnode_program_severity", "program_id", "severity"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    key: Mapped[str] = mapped_column(String, nullable=False)
    label: Mapped[str] = mapped_column(String, default="")
    status: Mapped[str] = mapped_column(String, default="active")
    severity: Mapped[str] = mapped_column(String, default="informational")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    first_seen: Mapped[str] = mapped_column(String, default=_now)
    last_seen: Mapped[str] = mapped_column(String, default=_now)
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class GraphEdge(Base):
    """Canonical graph relationship between two GraphNodes (deduplicated)."""
    __tablename__ = "graph_edges"
    __table_args__ = (
        UniqueConstraint("program_id", "src_node_id", "dst_node_id", "relation",
                         name="uq_graphedge_program_src_dst_relation"),
        Index("ix_graphedge_program", "program_id"),
        Index("ix_graphedge_src", "src_node_id"),
        Index("ix_graphedge_dst", "dst_node_id"),
        Index("ix_graphedge_relation", "relation"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    src_node_id: Mapped[int] = mapped_column(Integer, ForeignKey("graph_nodes.id"), nullable=False)
    dst_node_id: Mapped[int] = mapped_column(Integer, ForeignKey("graph_nodes.id"), nullable=False)
    relation: Mapped[str] = mapped_column(String, nullable=False)
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    source_module: Mapped[str] = mapped_column(String, default="")
    source_ref: Mapped[str] = mapped_column(String, default="")
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)


class GraphNodeSource(Base):
    """Provenance: a legacy row that contributed to a canonical GraphNode."""
    __tablename__ = "graph_node_sources"
    __table_args__ = (
        UniqueConstraint("source_table", "source_id",
                         name="uq_graphnodesource_table_id"),
        Index("ix_graphnodesource_node", "node_id"),
        Index("ix_graphnodesource_program", "program_id"),
        {"extend_existing": True}
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_id: Mapped[int] = mapped_column(Integer, ForeignKey("graph_nodes.id"), nullable=False)
    program_id: Mapped[int] = mapped_column(Integer, nullable=False)
    source_table: Mapped[str] = mapped_column(String, nullable=False)
    source_id: Mapped[str] = mapped_column(String, nullable=False)
    source_module: Mapped[str] = mapped_column(String, default="")
    confidence: Mapped[int] = mapped_column(Integer, default=50)
    extra_data: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)


class MobileApp(Base):
    __tablename__ = "mobile_apps"
    __table_args__ = (
        Index("ix_mobileapp_program", "program_id"),
        Index("ix_mobileapp_package", "package_name"),
        Index("ix_mobileapp_sha", "sha256"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    program_id: Mapped[int] = mapped_column(Integer, ForeignKey("programs.id"), nullable=False)
    package_name: Mapped[str] = mapped_column(String, default="")
    label: Mapped[str] = mapped_column(String, default="")
    version_name: Mapped[str] = mapped_column(String, default="")
    version_code: Mapped[str] = mapped_column(String, default="")
    min_sdk: Mapped[str] = mapped_column(String, default="")
    target_sdk: Mapped[str] = mapped_column(String, default="")
    compile_sdk: Mapped[str] = mapped_column(String, default="")
    platform: Mapped[str] = mapped_column(String, default="android")
    sha256: Mapped[str] = mapped_column(String, default="")
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    source_path: Mapped[str] = mapped_column(String, default="")
    debuggable: Mapped[bool] = mapped_column(Boolean, default=False)
    allow_backup: Mapped[bool] = mapped_column(Boolean, default=False)
    uses_cleartext_traffic: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    network_security_config: Mapped[str] = mapped_column(String, default="")
    permissions: Mapped[str] = mapped_column(Text, default="[]")
    sdks: Mapped[str] = mapped_column(Text, default="[]")
    endpoints: Mapped[str] = mapped_column(Text, default="[]")
    hosts: Mapped[str] = mapped_column(Text, default="[]")
    deep_links: Mapped[str] = mapped_column(Text, default="[]")
    secrets: Mapped[str] = mapped_column(Text, default="[]")
    features: Mapped[str] = mapped_column(Text, default="[]")
    native_libraries: Mapped[str] = mapped_column(Text, default="[]")
    dex_files: Mapped[str] = mapped_column(Text, default="[]")
    manifest: Mapped[str] = mapped_column(Text, default="{}")
    parse_warnings: Mapped[str] = mapped_column(Text, default="[]")
    framework: Mapped[str] = mapped_column(String, default="")
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    risk_band: Mapped[str] = mapped_column(String, default="")
    classes: Mapped[str] = mapped_column(Text, default="[]")
    native_methods: Mapped[str] = mapped_column(Text, default="[]")
    ipc_classes: Mapped[str] = mapped_column(Text, default="{}")
    native_libraries_detail: Mapped[str] = mapped_column(Text, default="[]")
    network_security: Mapped[str] = mapped_column(Text, default="{}")
    source_files: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[str] = mapped_column(String, default=_now)
    updated_at: Mapped[str] = mapped_column(String, default=_now)

    components: Mapped[list[MobileComponent]] = relationship(back_populates="app")
    certificates: Mapped[list[MobileCertificate]] = relationship(back_populates="app")


class MobileComponent(Base):
    __tablename__ = "mobile_components"
    __table_args__ = (
        Index("ix_mobilecomp_app", "app_id"),
        Index("ix_mobilecomp_kind", "kind"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("mobile_apps.id"))
    kind: Mapped[str] = mapped_column(String, default="")
    name: Mapped[str] = mapped_column(String, default="")
    exported: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    permission: Mapped[str] = mapped_column(String, default="")
    authorities: Mapped[str] = mapped_column(String, default="")
    grant_uri_permissions: Mapped[bool] = mapped_column(Boolean, default=False)
    intent_filters: Mapped[str] = mapped_column(Text, default="[]")
    attributes: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[str] = mapped_column(String, default=_now)

    app: Mapped[MobileApp] = relationship(back_populates="components")


class MobileCertificate(Base):
    __tablename__ = "mobile_certificates"
    __table_args__ = (Index("ix_mobilecert_app", "app_id"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    app_id: Mapped[int] = mapped_column(ForeignKey("mobile_apps.id"))
    sha256: Mapped[str] = mapped_column(String, default="")
    sha1: Mapped[str] = mapped_column(String, default="")
    subject: Mapped[str] = mapped_column(String, default="")
    issuer: Mapped[str] = mapped_column(String, default="")
    serial: Mapped[str] = mapped_column(String, default="")
    scheme: Mapped[str] = mapped_column(String, default="")
    not_before: Mapped[str] = mapped_column(String, default="")
    not_after: Mapped[str] = mapped_column(String, default="")
    created_at: Mapped[str] = mapped_column(String, default=_now)

    app: Mapped[MobileApp] = relationship(back_populates="certificates")
