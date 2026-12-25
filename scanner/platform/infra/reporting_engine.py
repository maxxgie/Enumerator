"""Reporting, Intelligence Delivery, and Export Platform.

Transforms normalized intelligence into structured, readable, actionable
reports. Consumes normalized intelligence, not raw engine outputs.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.reporting")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class ReportType(str, Enum):
    FULL_ASSESSMENT = "full_assessment"
    RECONNAISSANCE = "reconnaissance"
    VULNERABILITY = "vulnerability"
    CHANGE = "change"


class ExportFormat(str, Enum):
    HTML = "html"
    PDF = "pdf"
    MARKDOWN = "markdown"
    DOCX = "docx"
    JSON = "json"
    CSV = "csv"
    XML = "xml"
    SARIF = "sarif"


class ReportSection(str, Enum):
    EXECUTIVE_SUMMARY = "executive_summary"
    ATTACK_SURFACE = "attack_surface"
    ASSETS = "assets"
    TECHNOLOGIES = "technologies"
    SERVICES = "services"
    ENDPOINTS = "endpoints"
    VULNERABILITIES = "vulnerabilities"
    EVIDENCE = "evidence"
    RISK_ANALYSIS = "risk_analysis"
    RECOMMENDATIONS = "recommendations"


class SeverityLevel(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


_SEVERITY_ORDER = {
    SeverityLevel.CRITICAL: 0,
    SeverityLevel.HIGH: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.LOW: 3,
    SeverityLevel.INFO: 4,
}


# ---------------------------------------------------------------------------
# Data models
# ---------------------------------------------------------------------------

@dataclass
class EvidenceItem:
    """Evidence supporting a finding or asset."""

    evidence_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source: str = ""
    description: str = ""
    data: str = ""
    detected_at: float = field(default_factory=time.monotonic)
    confidence: float = 1.0

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "source": self.source,
            "description": self.description,
            "data": self.data,
            "detected_at": self.detected_at,
            "confidence": self.confidence,
        }


@dataclass
class Finding:
    """A security finding."""

    finding_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    severity: SeverityLevel = SeverityLevel.MEDIUM
    affected_asset: str = ""
    affected_endpoint: str = ""
    technology: str = ""
    evidence: List[EvidenceItem] = field(default_factory=list)
    remediation: str = ""
    cve: str = ""
    confidence: float = 1.0
    status: str = "open"  # open, resolved, false_positive
    discovered_at: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "affected_asset": self.affected_asset,
            "affected_endpoint": self.affected_endpoint,
            "technology": self.technology,
            "evidence": [e.to_dict() for e in self.evidence],
            "remediation": self.remediation,
            "cve": self.cve,
            "confidence": self.confidence,
            "status": self.status,
            "discovered_at": self.discovered_at,
        }


@dataclass
class Asset:
    """A discovered asset."""

    asset_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    asset_type: str = ""  # domain, ip, url, service, port
    value: str = ""
    parent: str = ""
    technologies: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    risk_score: float = 0.0
    first_seen: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)

    def to_dict(self) -> dict:
        return {
            "asset_id": self.asset_id,
            "name": self.name,
            "asset_type": self.asset_type,
            "value": self.value,
            "parent": self.parent,
            "technologies": list(self.technologies),
            "services": list(self.services),
            "risk_score": self.risk_score,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class Technology:
    """A detected technology."""

    tech_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    version: str = ""
    category: str = ""  # web_server, framework, cms, language, etc.
    affected_assets: List[str] = field(default_factory=list)
    confidence: float = 1.0
    outdated: bool = False

    def to_dict(self) -> dict:
        return {
            "tech_id": self.tech_id,
            "name": self.name,
            "version": self.version,
            "category": self.category,
            "affected_assets": list(self.affected_assets),
            "confidence": self.confidence,
            "outdated": self.outdated,
        }


@dataclass
class Service:
    """A discovered service."""

    service_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    port: int = 0
    protocol: str = "tcp"
    state: str = "open"
    asset: str = ""
    version: str = ""
    banner: str = ""
    exposed: bool = False

    def to_dict(self) -> dict:
        return {
            "service_id": self.service_id,
            "name": self.name,
            "port": self.port,
            "protocol": self.protocol,
            "state": self.state,
            "asset": self.asset,
            "version": self.version,
            "banner": self.banner,
            "exposed": self.exposed,
        }


@dataclass
class Endpoint:
    """A discovered endpoint."""

    endpoint_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    url: str = ""
    method: str = "GET"
    status_code: int = 0
    content_type: str = ""
    asset: str = ""
    technologies: List[str] = field(default_factory=list)
    parameters: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "endpoint_id": self.endpoint_id,
            "url": self.url,
            "method": self.method,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "asset": self.asset,
            "technologies": list(self.technologies),
            "parameters": list(self.parameters),
        }


@dataclass
class Recommendation:
    """An automated recommendation."""

    recommendation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    description: str = ""
    priority: SeverityLevel = SeverityLevel.MEDIUM
    category: str = ""
    related_finding: str = ""
    related_asset: str = ""

    def to_dict(self) -> dict:
        return {
            "recommendation_id": self.recommendation_id,
            "title": self.title,
            "description": self.description,
            "priority": self.priority.value,
            "category": self.category,
            "related_finding": self.related_finding,
            "related_asset": self.related_asset,
        }


# ---------------------------------------------------------------------------
# Report template
# ---------------------------------------------------------------------------

@dataclass
class ReportTemplate:
    """A report template definition."""

    template_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    report_type: ReportType = ReportType.FULL_ASSESSMENT
    sections: List[ReportSection] = field(default_factory=lambda: list(ReportSection))
    severity_filter: Optional[SeverityLevel] = None  # min severity to include
    include_evidence: bool = True
    include_recommendations: bool = True
    branding: Dict[str, str] = field(default_factory=dict)
    custom_css: str = ""

    def to_dict(self) -> dict:
        return {
            "template_id": self.template_id,
            "name": self.name,
            "report_type": self.report_type.value,
            "sections": [s.value for s in self.sections],
            "severity_filter": self.severity_filter.value if self.severity_filter else None,
            "include_evidence": self.include_evidence,
            "include_recommendations": self.include_recommendations,
            "branding": dict(self.branding),
        }


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass
class Report:
    """A generated report."""

    report_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    title: str = ""
    report_type: ReportType = ReportType.FULL_ASSESSMENT
    target: str = ""
    template_id: str = ""
    author: str = ""
    created_at: float = field(default_factory=time.monotonic)
    scan_version: str = ""
    sections: Dict[str, Any] = field(default_factory=dict)
    summary: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_level: str = "unknown"
    findings_count: Dict[str, int] = field(default_factory=dict)
    format: ExportFormat = ExportFormat.JSON
    content: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "report_type": self.report_type.value,
            "target": self.target,
            "template_id": self.template_id,
            "author": self.author,
            "created_at": self.created_at,
            "scan_version": self.scan_version,
            "summary": self.summary,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "findings_count": self.findings_count,
            "format": self.format.value,
            "metadata": self.metadata,
        }


# ---------------------------------------------------------------------------
# Report history entry
# ---------------------------------------------------------------------------

@dataclass
class ReportHistoryEntry:
    """A stored report history record."""

    report_id: str = ""
    title: str = ""
    report_type: str = ""
    target: str = ""
    template_id: str = ""
    author: str = ""
    created_at: float = 0.0
    scan_version: str = ""
    format: str = ""
    file_path: str = ""
    size_bytes: int = 0

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "report_type": self.report_type,
            "target": self.target,
            "template_id": self.template_id,
            "author": self.author,
            "created_at": self.created_at,
            "scan_version": self.scan_version,
            "format": self.format,
            "file_path": self.file_path,
            "size_bytes": self.size_bytes,
        }


# ---------------------------------------------------------------------------
# Report comparison result
# ---------------------------------------------------------------------------

@dataclass
class ReportComparison:
    """Comparison between two reports/scans."""

    previous_report_id: str = ""
    current_report_id: str = ""
    new_assets: List[str] = field(default_factory=list)
    removed_assets: List[str] = field(default_factory=list)
    new_technologies: List[str] = field(default_factory=list)
    removed_technologies: List[str] = field(default_factory=list)
    new_findings: List[str] = field(default_factory=list)
    resolved_findings: List[str] = field(default_factory=list)
    new_services: List[str] = field(default_factory=list)
    removed_services: List[str] = field(default_factory=list)
    new_endpoints: List[str] = field(default_factory=list)
    removed_endpoints: List[str] = field(default_factory=list)
    asset_delta: int = 0
    finding_delta: int = 0
    risk_delta: float = 0.0

    def to_dict(self) -> dict:
        return {
            "previous_report_id": self.previous_report_id,
            "current_report_id": self.current_report_id,
            "new_assets": list(self.new_assets),
            "removed_assets": list(self.removed_assets),
            "new_technologies": list(self.new_technologies),
            "removed_technologies": list(self.removed_technologies),
            "new_findings": list(self.new_findings),
            "resolved_findings": list(self.resolved_findings),
            "new_services": list(self.new_services),
            "removed_services": list(self.removed_services),
            "new_endpoints": list(self.new_endpoints),
            "removed_endpoints": list(self.removed_endpoints),
            "asset_delta": self.asset_delta,
            "finding_delta": self.finding_delta,
            "risk_delta": self.risk_delta,
        }

    def summary_text(self) -> str:
        lines = [
            f"Asset delta: {self.asset_delta:+d} ({len(self.new_assets)} new, {len(self.removed_assets)} removed)",
            f"Finding delta: {self.finding_delta:+d} ({len(self.new_findings)} new, {len(self.resolved_findings)} resolved)",
            f"Risk delta: {self.risk_delta:+.1f}",
            f"New technologies: {len(self.new_technologies)}",
            f"New services: {len(self.new_services)}",
            f"New endpoints: {len(self.new_endpoints)}",
        ]
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Risk scorer
# ---------------------------------------------------------------------------

class RiskScorer:
    """Calculate risk scores from intelligence data."""

    def __init__(self):
        self._weights = {
            "critical": 10,
            "high": 7,
            "medium": 4,
            "low": 1,
            "info": 0,
        }

    def score_findings(self, findings: List[Finding]) -> float:
        """Score based on findings. Returns 0-100."""
        if not findings:
            return 0.0
        total = 0.0
        for f in findings:
            weight = self._weights.get(f.severity.value, 0)
            total += weight * f.confidence
        # normalize to 0-100
        max_possible = len(findings) * 10
        if max_possible == 0:
            return 0.0
        score = min(100.0, (total / max_possible) * 100)
        return round(score, 1)

    def score_exposure(self, services: List[Service], endpoints: List[Endpoint]) -> float:
        """Score based on exposed services and endpoints."""
        exposed = sum(1 for s in services if s.exposed)
        total = len(services) if services else 1
        exposure_ratio = exposed / total
        endpoint_factor = min(1.0, len(endpoints) / 100.0)
        return round(exposure_ratio * 50 + endpoint_factor * 50, 1)

    def combined_risk(self, findings: List[Finding], services: List[Service],
                      endpoints: List[Endpoint], assets: List[Asset]) -> Tuple[float, str]:
        """Calculate combined risk score and level."""
        finding_score = self.score_findings(findings)
        exposure_score = self.score_exposure(services, endpoints)
        # weighted combination
        score = finding_score * 0.6 + exposure_score * 0.4
        score = round(min(100.0, score), 1)

        if score >= 80:
            level = "critical"
        elif score >= 60:
            level = "high"
        elif score >= 40:
            level = "medium"
        elif score >= 20:
            level = "low"
        else:
            level = "info"
        return score, level

    def finding_counts(self, findings: List[Finding]) -> Dict[str, int]:
        counts = {s.value: 0 for s in SeverityLevel}
        for f in findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        counts["total"] = len(findings)
        counts["open"] = sum(1 for f in findings if f.status == "open")
        counts["resolved"] = sum(1 for f in findings if f.status == "resolved")
        return counts


# ---------------------------------------------------------------------------
# Recommendation generator
# ---------------------------------------------------------------------------

class RecommendationEngine:
    """Generate automated recommendations from intelligence."""

    def generate(self, findings: List[Finding], technologies: List[Technology],
                 services: List[Service], assets: List[Asset]) -> List[Recommendation]:
        recs = []
        # from findings
        for f in findings:
            if f.status != "open":
                continue
            recs.append(Recommendation(
                title=f"Address: {f.title}",
                description=f.remediation or f"Review and remediate {f.title} on {f.affected_asset}",
                priority=f.severity,
                category="finding",
                related_finding=f.finding_id,
                related_asset=f.affected_asset,
            ))

        # from outdated technologies
        for t in technologies:
            if t.outdated:
                recs.append(Recommendation(
                    title=f"Upgrade {t.name}",
                    description=f"Version {t.version} of {t.name} is outdated. Upgrade to a supported version.",
                    priority=SeverityLevel.MEDIUM,
                    category="technology",
                    related_asset=",".join(t.affected_assets),
                ))

        # from exposed services
        for s in services:
            if s.exposed:
                recs.append(Recommendation(
                    title=f"Restrict access to {s.name} on port {s.port}",
                    description=f"Service {s.name} is externally exposed. Restrict access.",
                    priority=SeverityLevel.HIGH,
                    category="exposure",
                    related_asset=s.asset,
                ))

        # deduplicate by title
        seen = set()
        unique = []
        for r in recs:
            if r.title in seen:
                continue
            seen.add(r.title)
            unique.append(r)
        return unique


# ---------------------------------------------------------------------------
# Report generator
# ---------------------------------------------------------------------------

class ReportGenerator:
    """Centralized report generation service."""

    def __init__(self, storage_dir: Optional[str] = None, data_intelligence: Any = None):
        self.storage_dir = storage_dir or os.path.join(os.getcwd(), "reports")
        self._data_intelligence = data_intelligence
        self._lock = threading.RLock()
        self._history: List[ReportHistoryEntry] = []
        self._templates: Dict[str, ReportTemplate] = {}
        self._reports: Dict[str, Report] = {}
        self._risk_scorer = RiskScorer()
        self._rec_engine = RecommendationEngine()

        # default templates
        self._register_default_templates()

        os.makedirs(self.storage_dir, exist_ok=True)

    def _register_default_templates(self) -> None:
        templates = [
            ReportTemplate(
                name="Full Assessment",
                report_type=ReportType.FULL_ASSESSMENT,
                sections=list(ReportSection),
            ),
            ReportTemplate(
                name="Reconnaissance",
                report_type=ReportType.RECONNAISSANCE,
                sections=[ReportSection.EXECUTIVE_SUMMARY, ReportSection.ATTACK_SURFACE,
                          ReportSection.ASSETS, ReportSection.TECHNOLOGIES, ReportSection.ENDPOINTS],
            ),
            ReportTemplate(
                name="Vulnerability",
                report_type=ReportType.VULNERABILITY,
                sections=[ReportSection.EXECUTIVE_SUMMARY, ReportSection.VULNERABILITIES,
                          ReportSection.EVIDENCE, ReportSection.RISK_ANALYSIS, ReportSection.RECOMMENDATIONS],
            ),
            ReportTemplate(
                name="Change Report",
                report_type=ReportType.CHANGE,
                sections=[ReportSection.EXECUTIVE_SUMMARY, ReportSection.ASSETS,
                          ReportSection.TECHNOLOGIES, ReportSection.VULNERABILITIES],
            ),
        ]
        for t in templates:
            self._templates[t.template_id] = t

    # -- templates -----------------------------------------------------------

    def register_template(self, template: ReportTemplate) -> None:
        with self._lock:
            self._templates[template.template_id] = template

    def get_template(self, template_id: str) -> Optional[ReportTemplate]:
        with self._lock:
            return self._templates.get(template_id)

    def list_templates(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [t.to_dict() for t in self._templates.values()]

    def consume_data_intelligence(self, data_intelligence: Any) -> Dict[str, Any]:
        """Consume data intelligence output for report generation.

        Pulls entities (assets, technologies, services, endpoints, findings)
        from the data intelligence manager and returns them as a dict suitable
        for report generation.
        """
        result = {}
        try:
            entities = data_intelligence.get_all_entities()
            result = {
                "assets": entities.get("assets", []),
                "technologies": entities.get("technologies", []),
                "services": entities.get("services", []),
                "endpoints": entities.get("endpoints", []),
                "findings": entities.get("findings", []),
            }
        except Exception as exc:  # noqa: BLE001
            logger.error("failed to consume data intelligence: %s", exc)
        return result

    # -- generation ----------------------------------------------------------

    def generate(
        self,
        target: str,
        report_type: ReportType = ReportType.FULL_ASSESSMENT,
        template_id: Optional[str] = None,
        author: str = "",
        scan_version: str = "",
        assets: Optional[List[Asset]] = None,
        technologies: Optional[List[Technology]] = None,
        services: Optional[List[Service]] = None,
        endpoints: Optional[List[Endpoint]] = None,
        findings: Optional[List[Finding]] = None,
        sections_override: Optional[List[ReportSection]] = None,
        severity_filter: Optional[SeverityLevel] = None,
    ) -> Report:
        """Generate a report from intelligence data."""
        assets = assets or []
        technologies = technologies or []
        services = services or []
        endpoints = endpoints or []
        findings = findings or []

        # filter findings by severity
        if severity_filter is not None:
            min_order = _SEVERITY_ORDER.get(severity_filter, 4)
            findings = [f for f in findings
                        if _SEVERITY_ORDER.get(f.severity, 4) <= min_order]

        # resolve template
        template = None
        if template_id:
            template = self.get_template(template_id)
        if template is None:
            # find default for type
            for t in self._templates.values():
                if t.report_type == report_type:
                    template = t
                    break
        if template is None:
            template = list(self._templates.values())[0]

        sections = sections_override or template.sections

        # risk scoring
        risk_score, risk_level = self._risk_scorer.combined_risk(
            findings, services, endpoints, assets
        )
        finding_counts = self._risk_scorer.finding_counts(findings)

        # recommendations
        recommendations = []
        if ReportSection.RECOMMENDATIONS in sections:
            recommendations = self._rec_engine.generate(
                findings, technologies, services, assets
            )

        # executive summary
        exec_summary = self._build_executive_summary(
            target, assets, technologies, services, endpoints, findings, risk_score, risk_level
        )

        # build sections
        section_data = {}
        for sec in sections:
            section_data[sec.value] = self._build_section(
                sec, assets, technologies, services, endpoints, findings,
                recommendations, template
            )

        report = Report(
            title=f"{report_type.value.replace('_', ' ').title()} Report: {target}",
            report_type=report_type,
            target=target,
            template_id=template.template_id,
            author=author,
            scan_version=scan_version,
            sections=section_data,
            summary=exec_summary,
            risk_score=risk_score,
            risk_level=risk_level,
            findings_count=finding_counts,
            metadata={
                "asset_count": len(assets),
                "technology_count": len(technologies),
                "service_count": len(services),
                "endpoint_count": len(endpoints),
                "finding_count": len(findings),
                "recommendation_count": len(recommendations),
            },
        )

        # store report and history
        with self._lock:
            self._reports[report.report_id] = report
        self._store_history(report, "")
        return report

    def _build_executive_summary(self, target, assets, technologies, services,
                                 endpoints, findings, risk_score, risk_level) -> dict:
        critical = sum(1 for f in findings if f.severity == SeverityLevel.CRITICAL)
        high = sum(1 for f in findings if f.severity == SeverityLevel.HIGH)
        exposed_services = sum(1 for s in services if s.exposed)
        return {
            "target": target,
            "assets_discovered": len(assets),
            "technologies_detected": len(technologies),
            "services_found": len(services),
            "endpoints_found": len(endpoints),
            "total_findings": len(findings),
            "critical_findings": critical,
            "high_findings": high,
            "exposed_services": exposed_services,
            "risk_score": risk_score,
            "risk_level": risk_level,
        }

    def _build_section(self, section, assets, technologies, services, endpoints,
                       findings, recommendations, template) -> Any:
        include_evidence = template.include_evidence if template else True

        if section == ReportSection.EXECUTIVE_SUMMARY:
            return None  # handled in summary
        if section == ReportSection.ATTACK_SURFACE:
            return {
                "assets": len(assets),
                "services": len(services),
                "endpoints": len(endpoints),
                "exposed_services": sum(1 for s in services if s.exposed),
            }
        if section == ReportSection.ASSETS:
            return [a.to_dict() for a in assets]
        if section == ReportSection.TECHNOLOGIES:
            return [t.to_dict() for t in technologies]
        if section == ReportSection.SERVICES:
            return [s.to_dict() for s in services]
        if section == ReportSection.ENDPOINTS:
            return [e.to_dict() for e in endpoints]
        if section == ReportSection.VULNERABILITIES:
            result = []
            for f in findings:
                d = f.to_dict()
                if not include_evidence:
                    d["evidence"] = []
                result.append(d)
            return result
        if section == ReportSection.EVIDENCE:
            all_evidence = []
            for f in findings:
                for e in f.evidence:
                    all_evidence.append({
                        "finding": f.title,
                        "evidence": e.to_dict(),
                    })
            return all_evidence
        if section == ReportSection.RISK_ANALYSIS:
            return {
                "risk_score": 0,  # filled later
                "finding_counts": {},
            }
        if section == ReportSection.RECOMMENDATIONS:
            return [r.to_dict() for r in recommendations]
        return None

    # -- export --------------------------------------------------------------

    def export(self, report: Report, fmt: ExportFormat, output_path: Optional[str] = None) -> str:
        """Export a report to the given format. Returns content or file path."""
        if fmt == ExportFormat.JSON:
            content = self._export_json(report)
        elif fmt == ExportFormat.MARKDOWN:
            content = self._export_markdown(report)
        elif fmt == ExportFormat.HTML:
            content = self._export_html(report)
        elif fmt == ExportFormat.CSV:
            content = self._export_csv(report)
        elif fmt == ExportFormat.XML:
            content = self._export_xml(report)
        elif fmt == ExportFormat.SARIF:
            content = self._export_sarif(report)
        elif fmt == ExportFormat.PDF:
            content = self._export_pdf(report)
        elif fmt == ExportFormat.DOCX:
            content = self._export_docx(report)
        else:
            content = self._export_json(report)

        report.format = fmt

        if output_path:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            if isinstance(content, bytes):
                with open(output_path, "wb") as f:
                    f.write(content)
            else:
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(content)
                report.content = content
            self._store_history(report, output_path)
            return output_path

        if isinstance(content, str):
            report.content = content
        self._store_history(report, "")
        return content

    def _export_json(self, report: Report) -> str:
        data = report.to_dict()
        data["sections"] = report.sections
        return json.dumps(data, indent=2, default=str)

    def _export_markdown(self, report: Report) -> str:
        lines = []
        lines.append(f"# {report.title}")
        lines.append("")
        lines.append(f"**Target:** {report.target}")
        lines.append(f"**Risk Score:** {report.risk_score}/100 ({report.risk_level})")
        lines.append(f"**Created:** {report.created_at}")
        lines.append("")

        s = report.summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"- Assets discovered: {s.get('assets_discovered', 0)}")
        lines.append(f"- Technologies detected: {s.get('technologies_detected', 0)}")
        lines.append(f"- Services found: {s.get('services_found', 0)}")
        lines.append(f"- Endpoints found: {s.get('endpoints_found', 0)}")
        lines.append(f"- Total findings: {s.get('total_findings', 0)}")
        lines.append(f"- Critical: {s.get('critical_findings', 0)} | High: {s.get('high_findings', 0)}")
        lines.append(f"- Exposed services: {s.get('exposed_services', 0)}")
        lines.append("")

        # findings
        vulns = report.sections.get("vulnerabilities", [])
        if vulns:
            lines.append("## Vulnerabilities")
            lines.append("")
            for v in vulns:
                lines.append(f"### {v.get('title', 'Unknown')} ({v.get('severity', '')})")
                lines.append(f"- Asset: {v.get('affected_asset', '')}")
                lines.append(f"- {v.get('description', '')}")
                if v.get("remediation"):
                    lines.append(f"- Remediation: {v['remediation']}")
                lines.append("")

        # recommendations
        recs = report.sections.get("recommendations", [])
        if recs:
            lines.append("## Recommendations")
            lines.append("")
            for r in recs:
                lines.append(f"- **{r.get('title', '')}** ({r.get('priority', '')}): {r.get('description', '')}")
            lines.append("")

        return "\n".join(lines)

    def _export_html(self, report: Report) -> str:
        md = self._export_markdown(report)
        # simple markdown to html
        html = md.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        html = html.replace("# ", "<h1>").replace("\n## ", "\n<h2>").replace("\n### ", "\n<h3>")
        html = html.replace("\n- ", "\n<li>")
        html = html.replace("\n\n", "\n</p>\n<p>\n")
        return f"<!DOCTYPE html>\n<html><head><title>{report.title}</title></head><body><p>{html}</p></body></html>"

    def _export_csv(self, report: Report) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        # export findings as CSV
        writer.writerow(["title", "severity", "affected_asset", "description", "remediation"])
        for f in report.sections.get("vulnerabilities", []):
            writer.writerow([
                f.get("title", ""),
                f.get("severity", ""),
                f.get("affected_asset", ""),
                f.get("description", ""),
                f.get("remediation", ""),
            ])
        return output.getvalue()

    def _export_xml(self, report: Report) -> str:
        lines = ['<?xml version="1.0" encoding="UTF-8"?>']
        lines.append(f'<report id="{report.report_id}" target="{report.target}">')
        lines.append(f'  <title>{report.title}</title>')
        lines.append(f'  <risk_score>{report.risk_score}</risk_score>')
        lines.append(f'  <risk_level>{report.risk_level}</risk_level>')
        lines.append('  <findings>')
        for f in report.sections.get("vulnerabilities", []):
            lines.append(f'    <finding severity="{f.get("severity", "")}">')
            lines.append(f'      <title>{f.get("title", "")}</title>')
            lines.append(f'      <asset>{f.get("affected_asset", "")}</asset>')
            lines.append('    </finding>')
        lines.append('  </findings>')
        lines.append('</report>')
        return "\n".join(lines)

    def _export_sarif(self, report: Report) -> str:
        sarif = {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Enumerator",
                        "version": "1.0.0",
                    }
                },
                "results": [],
            }],
        }
        for f in report.sections.get("vulnerabilities", []):
            sarif["runs"][0]["results"].append({
                "ruleId": f.get("finding_id", ""),
                "level": self._sarif_level(f.get("severity", "medium")),
                "message": {"text": f.get("title", "")},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.get("affected_asset", "")},
                    }
                }],
            })
        return json.dumps(sarif, indent=2)

    def _sarif_level(self, severity: str) -> str:
        mapping = {
            "critical": "error",
            "high": "error",
            "medium": "warning",
            "low": "note",
            "info": "note",
        }
        return mapping.get(severity, "warning")

    # -- comparison ----------------------------------------------------------



    def _export_pdf(self, report: Report) -> str:
        """Export report to PDF using reportlab."""
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        from reportlab.lib.units import inch
        from reportlab.lib import colors

        styles = getSampleStyleSheet()
        story = []

        # Title
        title_style = styles['Title']
        story.append(Paragraph(report.title, title_style))
        story.append(Spacer(1, 12))

        # Meta info
        meta_style = styles['Normal']
        story.append(Paragraph(f"Target: {report.target}", meta_style))
        story.append(Paragraph(f"Risk Score: {report.risk_score}/100 ({report.risk_level})", meta_style))
        story.append(Paragraph(f"Created: {report.created_at}", meta_style))
        story.append(Spacer(1, 12))

        # Summary
        s = report.summary
        story.append(Paragraph("Executive Summary", styles['Heading2']))
        story.append(Paragraph(f"- Assets discovered: {s.get('assets_discovered', 0)}", meta_style))
        story.append(Paragraph(f"- Technologies detected: {s.get('technologies_detected', 0)}", meta_style))
        story.append(Paragraph(f"- Services found: {s.get('services_found', 0)}", meta_style))
        story.append(Paragraph(f"- Endpoints found: {s.get('endpoints_found', 0)}", meta_style))
        story.append(Paragraph(f"- Total findings: {s.get('total_findings', 0)}", meta_style))
        story.append(Paragraph(f"- Critical: {s.get('critical_findings', 0)} | High: {s.get('high_findings', 0)}", meta_style))
        story.append(Paragraph(f"- Exposed services: {s.get('exposed_services', 0)}", meta_style))
        story.append(Spacer(1, 12))

        # Vulnerabilities
        story.append(Paragraph("Vulnerabilities", styles['Heading2']))
        vulns = report.sections.get('vulnerabilities', [])
        if vulns:
            data = [['Title', 'Severity', 'Asset', 'Description', 'Remediation']]
            for v in vulns:
                data.append([
                    v.get('title', ''),
                    v.get('severity', ''),
                    v.get('affected_asset', ''),
                    v.get('description', ''),
                    v.get('remediation', ''),
                ])
            t = Table(data, colWidths=[2*inch, 1*inch, 1.5*inch, 3*inch, 2*inch])
            t.setStyle(TableStyle([
                ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
                ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
                ('GRID', (0, 0), (-1, -1), 0.5, colors.black),
                ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ]))
            story.append(t)
        else:
            story.append(Paragraph("No vulnerabilities found.", meta_style))
        story.append(Spacer(1, 12))

        # Recommendations
        story.append(Paragraph("Recommendations", styles['Heading2']))
        recs = report.sections.get('recommendations', [])
        if recs:
            for r in recs:
                story.append(Paragraph(f"- {r.get('title', '')} ({r.get('priority', '')}): {r.get('description', '')}", meta_style))
        else:
            story.append(Paragraph("No recommendations.", meta_style))

        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=letter)
        doc.build(story)
        return buf.getvalue()

    def _export_docx(self, report: Report) -> bytes:
        """Export report to DOCX using python-docx."""
        from docx import Document
        from docx.shared import Inches, Pt

        doc = Document()
        doc.add_heading(report.title, level=1)

        doc.add_paragraph(f"Target: {report.target}")
        doc.add_paragraph(f"Risk Score: {report.risk_score}/100 ({report.risk_level})")
        doc.add_paragraph(f"Created: {report.created_at}")

        doc.add_heading('Executive Summary', level=2)
        s = report.summary
        doc.add_paragraph(f"- Assets discovered: {s.get('assets_discovered', 0)}")
        doc.add_paragraph(f"- Technologies detected: {s.get('technologies_detected', 0)}")
        doc.add_paragraph(f"- Services found: {s.get('services_found', 0)}")
        doc.add_paragraph(f"- Endpoints found: {s.get('endpoints_found', 0)}")
        doc.add_paragraph(f"- Total findings: {s.get('total_findings', 0)}")
        doc.add_paragraph(f"- Critical: {s.get('critical_findings', 0)} | High: {s.get('high_findings', 0)}")
        doc.add_paragraph(f"- Exposed services: {s.get('exposed_services', 0)}")

        doc.add_heading('Vulnerabilities', level=2)
        vulns = report.sections.get('vulnerabilities', [])
        if vulns:
            table = doc.add_table(rows=1, cols=5)
            table.style = 'Table Grid'
            hdr = table.rows[0].cells
            hdr[0].text = 'Title'
            hdr[1].text = 'Severity'
            hdr[2].text = 'Asset'
            hdr[3].text = 'Description'
            hdr[4].text = 'Remediation'
            for v in vulns:
                row = table.add_row().cells
                row[0].text = v.get('title', '')
                row[1].text = v.get('severity', '')
                row[2].text = v.get('affected_asset', '')
                row[3].text = v.get('description', '')
                row[4].text = v.get('remediation', '')
        else:
            doc.add_paragraph('No vulnerabilities found.')

        doc.add_heading('Recommendations', level=2)
        recs = report.sections.get('recommendations', [])
        if recs:
            for r in recs:
                doc.add_paragraph(f"- {r.get('title', '')} ({r.get('priority', '')}): {r.get('description', '')}")
        else:
            doc.add_paragraph('No recommendations.')

        buf = io.BytesIO()
        doc.save(buf)
        return buf.getvalue()

    def compare(self, previous: Report, current: Report) -> ReportComparison:
        """Compare two reports and return differences."""
        prev_assets = {a.get("value", a.get("name", "")) for a in previous.sections.get("assets", [])}
        curr_assets = {a.get("value", a.get("name", "")) for a in current.sections.get("assets", [])}
        prev_techs = {t.get("name", "") for t in previous.sections.get("technologies", [])}
        curr_techs = {t.get("name", "") for t in current.sections.get("technologies", [])}
        prev_findings = {f.get("title", "") for f in previous.sections.get("vulnerabilities", [])}
        curr_findings = {f.get("title", "") for f in current.sections.get("vulnerabilities", [])}
        prev_services = {s.get("name", "") + str(s.get("port", "")) for s in previous.sections.get("services", [])}
        curr_services = {s.get("name", "") + str(s.get("port", "")) for s in current.sections.get("services", [])}
        prev_endpoints = {e.get("url", "") for e in previous.sections.get("endpoints", [])}
        curr_endpoints = {e.get("url", "") for e in current.sections.get("endpoints", [])}

        comp = ReportComparison(
            previous_report_id=previous.report_id,
            current_report_id=current.report_id,
            new_assets=sorted(curr_assets - prev_assets),
            removed_assets=sorted(prev_assets - curr_assets),
            new_technologies=sorted(curr_techs - prev_techs),
            removed_technologies=sorted(prev_techs - curr_techs),
            new_findings=sorted(curr_findings - prev_findings),
            resolved_findings=sorted(prev_findings - curr_findings),
            new_services=sorted(curr_services - prev_services),
            removed_services=sorted(prev_services - curr_services),
            new_endpoints=sorted(curr_endpoints - prev_endpoints),
            removed_endpoints=sorted(prev_endpoints - curr_endpoints),
            asset_delta=len(curr_assets) - len(prev_assets),
            finding_delta=len(curr_findings) - len(prev_findings),
            risk_delta=current.risk_score - previous.risk_score,
        )
        return comp

    # -- history -------------------------------------------------------------

    def _store_history(self, report: Report, file_path: str) -> None:
        entry = ReportHistoryEntry(
            report_id=report.report_id,
            title=report.title,
            report_type=report.report_type.value,
            target=report.target,
            template_id=report.template_id,
            author=report.author,
            created_at=report.created_at,
            scan_version=report.scan_version,
            format=report.format.value,
            file_path=file_path,
            size_bytes=len(report.content) if report.content else 0,
        )
        with self._lock:
            self._history.append(entry)

    def get_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return [h.to_dict() for h in self._history[-limit:]]

    def get_report(self, report_id: str) -> Optional[Report]:
        with self._lock:
            return self._reports.get(report_id)

    # -- scheduling (stub) ---------------------------------------------------

    def schedule_report(self, target: str, report_type: ReportType,
                        interval_hours: int = 24, **kwargs) -> str:
        """Schedule a recurring report. Returns schedule ID."""
        schedule_id = str(uuid.uuid4())
        logger.info("scheduled report %s for %s every %dh", schedule_id, target, interval_hours)
        return schedule_id


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_report_generator(storage_dir: Optional[str] = None, data_intelligence: Any = None) -> ReportGenerator:
    return ReportGenerator(storage_dir=storage_dir, data_intelligence=data_intelligence)


__all__ = [
    "ReportType", "ExportFormat", "ReportSection", "SeverityLevel",
    "EvidenceItem", "Finding", "Asset", "Technology", "Service", "Endpoint",
    "Recommendation", "ReportTemplate", "Report", "ReportHistoryEntry",
    "ReportComparison", "RiskScorer", "RecommendationEngine",
    "ReportGenerator", "create_report_generator",
]
