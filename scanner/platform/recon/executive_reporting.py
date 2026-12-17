"""Executive Reporting and Risk Posture module."""

from __future__ import annotations

import json
import statistics
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, cast


class RiskLevel(StrEnum):
    """Risk levels for executive reporting."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ReportFormat(StrEnum):
    """Report output formats."""
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    PDF = "pdf"
    EXECUTIVE_SUMMARY = "executive_summary"
    TECHNICAL = "technical"
    COMPLIANCE = "compliance"


class TrendDirection(StrEnum):
    """Trend directions."""
    IMPROVING = "improving"
    STABLE = "stable"
    DEGRADING = "degrading"


@dataclass
class RiskScore:
    """A risk score with breakdown."""
    overall: float
    confidentiality: float
    integrity: float
    availability: float
    exploitability: float
    remediation_effort: float
    business_impact: float


@dataclass
class FindingSummary:
    """Summary of a finding for executive report."""
    id: str
    title: str
    severity: RiskLevel
    cvss_score: float
    asset: str
    category: str
    status: str
    discovered: datetime
    remediation_deadline: datetime | None
    business_impact: str


@dataclass
class AssetRiskProfile:
    """Risk profile for an asset."""
    asset: str
    asset_type: str
    risk_score: RiskScore
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    total_findings: int
    last_scan: datetime
    trend: TrendDirection
    crown_jewel: bool = False


@dataclass
class ProgramRiskPosture:
    """Overall risk posture for a program."""
    program_id: str
    program_name: str
    overall_risk: RiskLevel
    risk_score: RiskScore
    asset_count: int
    critical_assets: int
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    findings_by_category: dict[str, int]
    findings_by_asset_type: dict[str, int]
    trend: TrendDirection
    last_assessment: datetime
    compliance_gaps: list[str]
    top_risks: list[FindingSummary]
    remediation_stats: dict[str, Any]
    compliance_status: dict[str, Any] = field(default_factory=dict)


@dataclass
class ExecutiveReport:
    """Executive report structure."""
    report_id: str
    program_id: str
    program_name: str
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    format: ReportFormat
    executive_summary: str
    risk_posture: ProgramRiskPosture
    key_metrics: dict[str, Any]
    top_findings: list[FindingSummary]
    asset_risk_profiles: list[AssetRiskProfile]
    trends: dict[str, Any]
    recommendations: list[str]
    compliance_status: dict[str, Any]


def calculate_risk_score(findings: list[dict], asset_criticality: float = 1.0) -> RiskScore:
    """Calculate risk score based on findings."""
    if not findings:
        return RiskScore(0, 0, 0, 0, 0, 0, 0)

    # Severity weights
    severity_weights = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 2,
        "info": 1,
    }

    # Category weights for CIA
    cia_weights = {
        "injection": {"confidentiality": 0.3, "integrity": 0.9, "availability": 0.3},
        "xss": {"confidentiality": 0.7, "integrity": 0.5, "availability": 0.1},
        "authentication": {"confidentiality": 0.8, "integrity": 0.6, "availability": 0.2},
        "authorization": {"confidentiality": 0.6, "integrity": 0.8, "availability": 0.2},
        "information-disclosure": {"confidentiality": 0.9, "integrity": 0.2, "availability": 0.1},
        "takeover": {"confidentiality": 0.8, "integrity": 0.7, "availability": 0.6},
        "misconfiguration": {"confidentiality": 0.4, "integrity": 0.5, "availability": 0.4},
        "business-logic": {"confidentiality": 0.5, "integrity": 0.7, "availability": 0.3},
        "cryptography": {"confidentiality": 0.9, "integrity": 0.8, "availability": 0.1},
    }

    total_weighted = 0
    cia_totals: dict[str, float] = {"confidentiality": 0.0, "integrity": 0.0, "availability": 0.0}
    exploitability_scores = []
    remediation_scores = []
    business_impact_scores = []

    for f in findings:
        severity = f.get("severity", "info").lower()
        weight = severity_weights.get(severity, 1)
        category = f.get("category", "misconfiguration")
        cia = cia_weights.get(category, {"confidentiality": 0.5, "integrity": 0.5, "availability": 0.5})

        total_weighted += weight
        cia_totals["confidentiality"] += weight * cia["confidentiality"]
        cia_totals["integrity"] += weight * cia["integrity"]
        cia_totals["availability"] += weight * cia["availability"]

        # Exploitability based on CVSS or severity
        cvss = f.get("cvss_score", weight)
        exploitability_scores.append(min(cvss / 10.0, 1.0))

        # Remediation effort (inverse of complexity)
        complexity = f.get("remediation_complexity", "medium")
        complexity_map = {"low": 0.3, "medium": 0.6, "high": 0.9}
        remediation_scores.append(complexity_map.get(complexity, 0.6))

        # Business impact
        impact = f.get("business_impact", "medium")
        impact_map = {"low": 0.3, "medium": 0.6, "high": 0.9, "critical": 1.0}
        business_impact_scores.append(impact_map.get(impact, 0.6))

    max_possible = len(findings) * 10
    overall = min((total_weighted / max_possible) * 100 * asset_criticality, 100)

    cia_max = len(findings) * 10 * 0.9
    confidentiality = min((cia_totals["confidentiality"] / cia_max) * 100 * asset_criticality, 100)
    integrity = min((cia_totals["integrity"] / cia_max) * 100 * asset_criticality, 100)
    availability = min((cia_totals["availability"] / cia_max) * 100 * asset_criticality, 100)

    exploitability = statistics.mean(exploitability_scores) * 100 if exploitability_scores else 0
    remediation_effort = statistics.mean(remediation_scores) * 100 if remediation_scores else 0
    business_impact = statistics.mean(business_impact_scores) * 100 if business_impact_scores else 0

    return RiskScore(
        overall=round(overall, 1),
        confidentiality=round(confidentiality, 1),
        integrity=round(integrity, 1),
        availability=round(availability, 1),
        exploitability=round(exploitability, 1),
        remediation_effort=round(remediation_effort, 1),
        business_impact=round(business_impact, 1),
    )


def determine_risk_level(score: float) -> RiskLevel:
    """Determine risk level from score."""
    if score >= 80:
        return RiskLevel.CRITICAL
    elif score >= 60:
        return RiskLevel.HIGH
    elif score >= 40:
        return RiskLevel.MEDIUM
    elif score >= 20:
        return RiskLevel.LOW
    return RiskLevel.INFO


def calculate_trend(current: float, previous: float) -> TrendDirection:
    """Calculate trend direction."""
    if current < previous - 5:
        return TrendDirection.IMPROVING
    elif current > previous + 5:
        return TrendDirection.DEGRADING
    return TrendDirection.STABLE


def generate_executive_summary(posture: ProgramRiskPosture) -> str:
    """Generate executive summary text."""
    risk_text = {
        RiskLevel.CRITICAL: "CRITICAL - Immediate executive attention required",
        RiskLevel.HIGH: "HIGH - Urgent remediation needed",
        RiskLevel.MEDIUM: "MEDIUM - Planned remediation required",
        RiskLevel.LOW: "LOW - Monitor and address in next cycle",
        RiskLevel.INFO: "INFORMATIONAL - No immediate action needed",
    }

    summary = f"""
# Executive Security Risk Assessment

**Program:** {posture.program_name} ({posture.program_id})
**Assessment Date:** {posture.last_assessment.strftime('%Y-%m-%d')}
**Overall Risk Level:** {posture.overall_risk.value.upper()} - {risk_text[posture.overall_risk]}

## Key Findings

- **Total Assets:** {posture.asset_count}
- **Critical Assets:** {posture.critical_assets}
- **Total Findings:** {posture.total_findings}
  - Critical: {posture.critical_findings}
  - High: {posture.high_findings}
  - Medium: {posture.medium_findings}
  - Low: {posture.low_findings}

## Risk Score Breakdown

- **Overall Risk Score:** {posture.risk_score.overall}/100
- **Confidentiality Risk:** {posture.risk_score.confidentiality}/100
- **Integrity Risk:** {posture.risk_score.integrity}/100
- **Availability Risk:** {posture.risk_score.availability}/100
- **Exploitability:** {posture.risk_score.exploitability}/100
- **Business Impact:** {posture.risk_score.business_impact}/100

## Trend

**Risk Trend:** {posture.trend.value.upper()}

## Top Risks Requiring Attention
"""

    for i, finding in enumerate(posture.top_risks[:5], 1):
        summary += f"{i}. **{finding.title}** ({finding.severity.value.upper()}) - {finding.asset}\n"

    summary += f"""

## Recommendations

1. Prioritize remediation of {posture.critical_findings} critical and {posture.high_findings} high-severity findings
2. Focus on {posture.critical_assets} critical assets first
3. Address compliance gaps: {', '.join(posture.compliance_gaps) if posture.compliance_gaps else 'None identified'}
4. Implement continuous monitoring for crown jewel assets
5. Review and update incident response procedures

## Compliance Status
"""

    for framework, status in posture.compliance_status.items():
        summary += f"- **{framework}:** {status}\n"

    return summary


def generate_technical_report(posture: ProgramRiskPosture, findings: list[dict]) -> str:
    """Generate technical report."""
    report = f"""
# Technical Security Assessment Report

**Program:** {posture.program_name} ({posture.program_id})
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
**Period:** {posture.last_assessment.strftime('%Y-%m-%d')} to {datetime.now().strftime('%Y-%m-%d')}

## Risk Posture Summary

- **Overall Risk:** {posture.overall_risk.value.upper()} ({posture.risk_score.overall}/100)
- **Assets Scanned:** {posture.asset_count}
- **Critical Assets:** {posture.critical_assets}
- **Total Findings:** {posture.total_findings}

### Risk Score Breakdown
- Confidentiality: {posture.risk_score.confidentiality}/100
- Integrity: {posture.risk_score.integrity}/100
- Availability: {posture.risk_score.availability}/100
- Exploitability: {posture.risk_score.exploitability}/100
- Remediation Effort: {posture.risk_score.remediation_effort}/100
- Business Impact: {posture.risk_score.business_impact}/100

## Findings by Category
"""

    for cat, count in sorted(posture.findings_by_category.items(), key=lambda x: -x[1]):
        report += f"- {cat}: {count}\n"

    report += "\n## Findings by Asset Type\n"
    for atype, count in sorted(posture.findings_by_asset_type.items(), key=lambda x: -x[1]):
        report += f"- {atype}: {count}\n"

    report += "\n## Top Findings\n"
    for i, f in enumerate(posture.top_risks[:10], 1):
        report += f"""
### {i}. {f.title}
- **Severity:** {f.severity.value.upper()}
- **CVSS:** {f.cvss_score}
- **Asset:** {f.asset}
- **Category:** {f.category}
- **Status:** {f.status}
- **Discovered:** {f.discovered.strftime('%Y-%m-%d')}
- **Remediation Deadline:** {f.remediation_deadline.strftime('%Y-%m-%d') if f.remediation_deadline else 'Not set'}
- **Business Impact:** {f.business_impact}
"""

    report += "\n## Asset Risk Profiles\n"
    for asset in cast(Any, posture).asset_risk_profiles[:20]:
        report += f"""
### {asset.asset} ({asset.asset_type})
- **Risk Score:** {asset.risk_score.overall}/100
- **Trend:** {asset.trend.value.upper()}
- **Crown Jewel:** {'Yes' if asset.crown_jewel else 'No'}
- **Findings:** {asset.total_findings} (C:{asset.critical_findings} H:{asset.high_findings} M:{asset.medium_findings} L:{asset.low_findings})
- **Last Scan:** {asset.last_scan.strftime('%Y-%m-%d')}
"""

    return report


def generate_compliance_report(posture: ProgramRiskPosture) -> str:
    """Generate compliance-focused report."""
    report = f"""
# Compliance Status Report

**Program:** {posture.program_name} ({posture.program_id})
**Assessment Date:** {posture.last_assessment.strftime('%Y-%m-%d')}

## Compliance Framework Mapping

| Framework | Status | Gaps | Findings |
|-----------|--------|------|----------|
"""

    frameworks = {
        "OWASP Top 10": ["A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10"],
        "NIST CSF": ["IDENTIFY", "PROTECT", "DETECT", "RESPOND", "RECOVER"],
        "ISO 27001": ["A.5", "A.6", "A.7", "A.8", "A.9", "A.10", "A.11", "A.12", "A.13", "A.14", "A.15", "A.16", "A.17", "A.18"],
        "PCI DSS": ["Req 1", "Req 2", "Req 3", "Req 4", "Req 5", "Req 6", "Req 7", "Req 8", "Req 9", "Req 10", "Req 11", "Req 12"],
    }

    for framework in frameworks:
        status = posture.compliance_status.get(framework, "Not Assessed")
        gaps = [g for g in posture.compliance_gaps if framework in g]
        relevant_findings = sum(1 for f in posture.top_risks if framework.lower() in f.category.lower())
        report += f"| {framework} | {status} | {len(gaps)} | {relevant_findings} |\n"

    report += """

## Identified Compliance Gaps

"""
    for gap in posture.compliance_gaps:
        report += f"- {gap}\n"

    if not posture.compliance_gaps:
        report += "No specific compliance gaps identified.\n"

    report += """

## Recommendations for Compliance

1. Address all critical and high findings mapped to compliance requirements
2. Implement compensating controls for findings that cannot be immediately remediated
3. Document risk acceptance for findings with approved exceptions
4. Schedule follow-up assessment to verify remediation
5. Update policies and procedures based on findings
"""

    return report


def export_report_json(report: ExecutiveReport) -> str:
    """Export report as JSON."""
    return json.dumps({
        "report_id": report.report_id,
        "program_id": report.program_id,
        "program_name": report.program_name,
        "generated_at": report.generated_at.isoformat(),
        "period_start": report.period_start.isoformat(),
        "period_end": report.period_end.isoformat(),
        "format": report.format.value,
        "executive_summary": report.executive_summary,
        "risk_posture": {
            "program_id": report.risk_posture.program_id,
            "program_name": report.risk_posture.program_name,
            "overall_risk": report.risk_posture.overall_risk.value,
            "risk_score": {
                "overall": report.risk_posture.risk_score.overall,
                "confidentiality": report.risk_posture.risk_score.confidentiality,
                "integrity": report.risk_posture.risk_score.integrity,
                "availability": report.risk_posture.risk_score.availability,
                "exploitability": report.risk_posture.risk_score.exploitability,
                "remediation_effort": report.risk_posture.risk_score.remediation_effort,
                "business_impact": report.risk_posture.risk_score.business_impact,
            },
            "asset_count": report.risk_posture.asset_count,
            "critical_assets": report.risk_posture.critical_assets,
            "total_findings": report.risk_posture.total_findings,
            "critical_findings": report.risk_posture.critical_findings,
            "high_findings": report.risk_posture.high_findings,
            "medium_findings": report.risk_posture.medium_findings,
            "low_findings": report.risk_posture.low_findings,
            "findings_by_category": report.risk_posture.findings_by_category,
            "findings_by_asset_type": report.risk_posture.findings_by_asset_type,
            "trend": report.risk_posture.trend.value,
            "last_assessment": report.risk_posture.last_assessment.isoformat(),
            "compliance_gaps": report.risk_posture.compliance_gaps,
            "top_risks": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity.value,
                    "cvss_score": f.cvss_score,
                    "asset": f.asset,
                    "category": f.category,
                    "status": f.status,
                    "discovered": f.discovered.isoformat(),
                    "remediation_deadline": f.remediation_deadline.isoformat() if f.remediation_deadline else None,
                    "business_impact": f.business_impact,
                }
                for f in report.risk_posture.top_risks
            ],
            "remediation_stats": report.risk_posture.remediation_stats,
        },
        "key_metrics": report.key_metrics,
        "top_findings": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity.value,
                "cvss_score": f.cvss_score,
                "asset": f.asset,
                "category": f.category,
                "status": f.status,
                "discovered": f.discovered.isoformat(),
                "remediation_deadline": f.remediation_deadline.isoformat() if f.remediation_deadline else None,
                "business_impact": f.business_impact,
            }
            for f in report.top_findings
        ],
        "asset_risk_profiles": [
            {
                "asset": a.asset,
                "asset_type": a.asset_type,
                "risk_score": {
                    "overall": a.risk_score.overall,
                    "confidentiality": a.risk_score.confidentiality,
                    "integrity": a.risk_score.integrity,
                    "availability": a.risk_score.availability,
                    "exploitability": a.risk_score.exploitability,
                    "remediation_effort": a.risk_score.remediation_effort,
                    "business_impact": a.risk_score.business_impact,
                },
                "critical_findings": a.critical_findings,
                "high_findings": a.high_findings,
                "medium_findings": a.medium_findings,
                "low_findings": a.low_findings,
                "total_findings": a.total_findings,
                "last_scan": a.last_scan.isoformat(),
                "trend": a.trend.value,
                "crown_jewel": a.crown_jewel,
            }
            for a in report.asset_risk_profiles
        ],
        "trends": report.trends,
        "recommendations": report.recommendations,
        "compliance_status": report.compliance_status,
    }, indent=2)


def export_report_markdown(report: ExecutiveReport) -> str:
    """Export report as Markdown."""
    md = f"""# Executive Security Report

**Report ID:** {report.report_id}
**Program:** {report.program_name} ({report.program_id})
**Generated:** {report.generated_at.strftime('%Y-%m-%d %H:%M:%S')}
**Period:** {report.period_start.strftime('%Y-%m-%d')} to {report.period_end.strftime('%Y-%m-%d')}

---

{report.executive_summary}

---

## Key Metrics

| Metric | Value |
|--------|-------|
| Overall Risk Score | {report.risk_posture.risk_score.overall}/100 |
| Confidentiality Risk | {report.risk_posture.risk_score.confidentiality}/100 |
| Integrity Risk | {report.risk_posture.risk_score.integrity}/100 |
| Availability Risk | {report.risk_posture.risk_score.availability}/100 |
| Exploitability | {report.risk_posture.risk_score.exploitability}/100 |
| Business Impact | {report.risk_posture.risk_score.business_impact}/100 |
| Total Assets | {report.risk_posture.asset_count} |
| Critical Assets | {report.risk_posture.critical_assets} |
| Total Findings | {report.risk_posture.total_findings} |
| Critical Findings | {report.risk_posture.critical_findings} |
| High Findings | {report.risk_posture.high_findings} |
| Medium Findings | {report.risk_posture.medium_findings} |
| Low Findings | {report.risk_posture.low_findings} |

---

## Top Findings

| # | Title | Severity | CVSS | Asset | Category | Status |
|---|-------|----------|------|-------|----------|--------|
"""

    for i, f in enumerate(report.top_findings[:10], 1):
        md += f"| {i} | {f.title} | {f.severity.value.upper()} | {f.cvss_score} | {f.asset} | {f.category} | {f.status} |\n"

    md += """

---

## Asset Risk Profiles

| Asset | Type | Risk Score | Trend | Crown Jewel | Findings (C/H/M/L) |
|-------|------|------------|-------|-------------|---------------------|
"""

    for a in report.asset_risk_profiles[:20]:
        crown = "✓" if a.crown_jewel else ""
        md += f"| {a.asset} | {a.asset_type} | {a.risk_score.overall}/100 | {a.trend.value.upper()} | {crown} | {a.critical_findings}/{a.high_findings}/{a.medium_findings}/{a.low_findings} |\n"

    md += """

---

## Recommendations

"""

    for i, rec in enumerate(report.recommendations, 1):
        md += f"{i}. {rec}\n"

    md += """

---

## Compliance Status

| Framework | Status |
|-----------|--------|
"""

    for framework, status in report.compliance_status.items():
        md += f"| {framework} | {status} |\n"

    return md


# Report templates
REPORT_TEMPLATES = {
    ReportFormat.EXECUTIVE_SUMMARY: generate_executive_summary,
    ReportFormat.TECHNICAL: generate_technical_report,
    ReportFormat.COMPLIANCE: generate_compliance_report,
    ReportFormat.JSON: export_report_json,
    ReportFormat.MARKDOWN: export_report_markdown,
}