"""Professional Reporting and Knowledge Management Layer.

Transforms validated security intelligence into structured reports, dashboards,
and reusable organizational knowledge.

Provides:
- Knowledge Base (finding explanations, remediation guidance, technology info)
- Finding Knowledge Templates
- Remediation Tracking
- Evidence Management
- Intelligence Search
- Risk Dashboard
- Report Manager (API integration)
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from .reporting_engine import (
    ReportGenerator, ReportType, ExportFormat, ReportSection,
    SeverityLevel, Finding, Asset, Technology, Service, Endpoint,
    Recommendation, ReportTemplate, RiskScorer, RecommendationEngine,
    EvidenceItem,
)

logger = logging.getLogger("enumerator.infra.knowledge_management")


# ---------------------------------------------------------------------------
# Finding Knowledge Template
# ---------------------------------------------------------------------------

@dataclass
class FindingKnowledgeTemplate:
    """Reusable template for finding explanations."""

    finding_type: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    references: List[str] = field(default_factory=list)
    severity: Optional[SeverityLevel] = None
    confidence: float = 1.0

    def to_dict(self) -> dict:
        return {
            "finding_type": self.finding_type,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "references": list(self.references),
            "severity": self.severity.value if self.severity else None,
            "confidence": self.confidence,
        }


# ---------------------------------------------------------------------------
# Knowledge Base
# ---------------------------------------------------------------------------

class KnowledgeBase:
    """Store and retrieve security knowledge.

    Provides:
    - Finding explanations
    - Remediation guidance
    - Technology information
    - Security notes
    - Assessment history
    """

    def __init__(self, max_entries: int = 50000):
        self.max_entries = max_entries
        self._templates: Dict[str, FindingKnowledgeTemplate] = {}
        self._history: List[Dict[str, Any]] = []
        self._lock = threading.RLock()

    def register_template(self, template: FindingKnowledgeTemplate) -> None:
        with self._lock:
            self._templates[template.finding_type] = template
            if len(self._templates) > self.max_entries:
                first_key = list(self._templates.keys())[0]
                del self._templates[first_key]

    def get_template(self, finding_type: str) -> Optional[FindingKnowledgeTemplate]:
        with self._lock:
            return self._templates.get(finding_type)

    def search_templates(self, keyword: str) -> List[FindingKnowledgeTemplate]:
        with self._lock:
            results = []
            for t in self._templates.values():
                if keyword.lower() in t.finding_type.lower() or keyword.lower() in t.description.lower():
                    results.append(t)
            return results

    def add_history(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._history.append(entry)
            if len(self._history) > self.max_entries:
                self._history = self._history[-self.max_entries // 2:]

    def get_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return self._history[-limit:]

    def search_history(self, keyword: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            results = []
            for entry in self._history:
                if keyword.lower() in str(entry).lower():
                    results.append(entry)
                    if len(results) >= limit:
                        break
            return results

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "templates_registered": len(self._templates),
                "history_entries": len(self._history),
            }


# ---------------------------------------------------------------------------
# Remediation Tracker
# ---------------------------------------------------------------------------

@dataclass
class RemediationRecord:
    """Track remediation of a finding."""

    record_id: str = field(default_factory=lambda: f"rem-{uuid.uuid4().hex[:12]}")
    finding_id: str = ""
    assigned_owner: str = ""
    status: str = "open"  # open, in_progress, resolved, verified, closed
    deadline: float = field(default_factory=time.monotonic)
    resolved_at: Optional[float] = None
    resolution_evidence: str = ""
    notes: List[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.monotonic)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "record_id": self.record_id,
            "finding_id": self.finding_id,
            "assigned_owner": self.assigned_owner,
            "status": self.status,
            "deadline": self.deadline,
            "resolved_at": self.resolved_at,
            "resolution_evidence": self.resolution_evidence,
            "notes": list(self.notes),
            "created_at": self.created_at,
            "metadata": dict(self.metadata),
        }


class RemediationTracker:
    """Track remediation status of findings.

    Provides:
    - Assign owners
    - Track status
    - Manage deadlines
    - Record resolution evidence
    """

    def __init__(self):
        self._records: Dict[str, RemediationRecord] = {}
        self._lock = threading.RLock()

    def create_record(self, finding_id: str, assigned_owner: str = "") -> RemediationRecord:
        record = RemediationRecord(
            finding_id=finding_id,
            assigned_owner=assigned_owner,
        )
        with self._lock:
            self._records[finding_id] = record
        return record

    def get_record(self, finding_id: str) -> Optional[RemediationRecord]:
        with self._lock:
            return self._records.get(finding_id)

    def update_status(self, finding_id: str, status: str,
                      resolution_evidence: str = "",
                      notes: Optional[List[str]] = None) -> Optional[RemediationRecord]:
        with self._lock:
            record = self._records.get(finding_id)
            if record:
                record.status = status
                if resolution_evidence:
                    record.resolution_evidence = resolution_evidence
                if notes:
                    record.notes.extend(notes)
                record.resolved_at = time.monotonic() if status in ("resolved", "closed") else None
        return self._records.get(finding_id)

    def get_all_records(self) -> List[RemediationRecord]:
        with self._lock:
            return list(self._records.values())

    def get_by_status(self, status: str) -> List[RemediationRecord]:
        with self._lock:
            return [r for r in self._records.values() if r.status == status]

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._records)
            by_status = {}
            for r in self._records.values():
                s = r.status
                by_status[s] = by_status.get(s, 0) + 1
            return {
                "total_records": total,
                "by_status": by_status,
            }


# ---------------------------------------------------------------------------
# Evidence Manager
# ---------------------------------------------------------------------------

class EvidenceManager:
    """Organize evidence by assessment, asset, and finding.

    Provides:
    - Evidence storage and retrieval
    - Organization by assessment/asset/finding
    - Evidence grouping and deduplication
    """

    def __init__(self):
        # key: assessment_id -> {asset_id -> {finding_id -> [EvidenceItem]}}
        self._evidence: Dict[str, Dict[str, Dict[str, List[EvidenceItem]]]] = {}
        self._lock = threading.RLock()

    def add(self, assessment_id: str, asset_id: str, finding_id: str,
            evidence: EvidenceItem) -> None:
        with self._lock:
            ae = self._evidence.setdefault(assessment_id, {})
            be = ae.setdefault(asset_id, {})
            be.setdefault(finding_id, []).append(evidence)

    def get(self, assessment_id: str, asset_id: str, finding_id: str) -> List[EvidenceItem]:
        with self._lock:
            ae = self._evidence.get(assessment_id)
            if ae is None:
                return []
            be = ae.get(asset_id)
            if be is None:
                return []
            fe = be.get(finding_id)
            if fe is None:
                return []
            return list(fe)

    def by_assessment(self, assessment_id: str) -> Dict[str, Dict[str, List[EvidenceItem]]]:
        with self._lock:
            return self._evidence.get(assessment_id, {})

    def by_asset(self, assessment_id: str, asset_id: str) -> Dict[str, List[EvidenceItem]]:
        with self._lock:
            ae = self._evidence.get(assessment_id)
            if ae is None:
                return {}
            return ae.get(asset_id, {})

    def by_finding(self, assessment_id: str, asset_id: str, finding_id: str) -> List[EvidenceItem]:
        with self._lock:
            ae = self._evidence.get(assessment_id)
            if ae is None:
                return []
            be = ae.get(asset_id)
            if be is None:
                return []
            fe = be.get(finding_id)
            if fe is None:
                return []
            return list(fe)

    def get_all(self) -> Dict[str, Dict[str, Dict[str, List[EvidenceItem]]]]:
        with self._lock:
            return dict(self._evidence)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            total = 0
            for ae in self._evidence.values():
                for be in ae.values():
                    for fe in be.values():
                        total += len(fe)
            return {
                "assessments": len(self._evidence),
                "total_evidence_items": total,
            }


# ---------------------------------------------------------------------------
# Intelligence Search
# ---------------------------------------------------------------------------

class IntelligenceSearch:
    """Search capability for intelligence data.

    Allows users to query:
    - Show all historical SQL injection findings.
    - Show all assets running Apache.
    - Show resolved findings from last year.
    """

    def __init__(self, knowledge_base: KnowledgeBase,
                 remediation_tracker: RemediationTracker,
                 evidence_manager: EvidenceManager,
                 report_generator: ReportGenerator):
        self._kb = knowledge_base
        self._rt = remediation_tracker
        self._em = evidence_manager
        self._rg = report_generator
        self._lock = threading.RLock()

    def search_findings(self, keyword: str, asset: Optional[str] = None,
                        severity: Optional[SeverityLevel] = None,
                        status: Optional[str] = None,
                        limit: int = 100) -> List[Dict[str, Any]]:
        """Search findings by keyword."""
        results = []
        with self._lock:
            all_reports = self._rg.get_history(limit=500)
            for entry in all_reports:
                report_id = entry.get("report_id", "")
                report = self._rg.get_report(report_id)
                if report is None:
                    continue
                vulns = report.sections.get("vulnerabilities", [])
                for f in vulns:
                    title = f.get("title", "")
                    desc = f.get("description", "")
                    if keyword.lower() in title.lower() or keyword.lower() in desc.lower():
                        if asset and f.get("affected_asset") != asset:
                            continue
                        if severity and f.get("severity") != severity.value:
                            continue
                        if status and f.get("status") != status:
                            continue
                        results.append({
                            "finding_id": f.get("finding_id", ""),
                            "title": title,
                            "severity": f.get("severity", ""),
                            "asset": f.get("affected_asset", ""),
                            "description": desc,
                        })
                        if len(results) >= limit:
                            break
                if len(results) >= limit:
                    break
        return results

    def search_assets(self, keyword: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Search assets by keyword."""
        results = []
        with self._lock:
            all_reports = self._rg.get_history(limit=500)
            for entry in all_reports:
                report_id = entry.get("report_id", "")
                report = self._rg.get_report(report_id)
                if report is None:
                    continue
                assets = report.sections.get("assets", [])
                for a in assets:
                    name = a.get("name", "") or a.get("value", "")
                    if keyword.lower() in name.lower():
                        results.append({
                            "asset_id": a.get("asset_id", ""),
                            "name": name,
                            "asset_type": a.get("asset_type", ""),
                        })
                        if len(results) >= limit:
                            break
                if len(results) >= limit:
                    break
        return results

    def search_remediation(self, keyword: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Search remediation records."""
        results = []
        with self._lock:
            records = self._rt.get_all_records()
            for r in records:
                if keyword.lower() in r.assigned_owner.lower() or \
                   keyword.lower() in r.resolution_evidence.lower() or \
                   keyword.lower() in str(r.notes).lower():
                    results.append({
                        "record_id": r.record_id,
                        "finding_id": r.finding_id,
                        "assigned_owner": r.assigned_owner,
                        "status": r.status,
                        "resolution_evidence": r.resolution_evidence,
                    })
                    if len(results) >= limit:
                        break
        return results

    def search_history(self, keyword: str, limit: int = 100) -> List[Dict[str, Any]]:
        """Search knowledge base history."""
        with self._lock:
            return self._kb.search_history(keyword, limit)


# ---------------------------------------------------------------------------
# Risk Dashboard
# ---------------------------------------------------------------------------

class RiskDashboard:
    """Create visual security summaries.

    Display:
    - severity distribution
    - asset exposure
    - trends
    - remediation progress
    """

    def __init__(self, report_generator: ReportGenerator,
                 remediation_tracker: RemediationTracker,
                 knowledge_base: KnowledgeBase):
        self._rg = report_generator
        self._rt = remediation_tracker
        self._kb = knowledge_base
        self._lock = threading.RLock()

    def severity_distribution(self, reports: Optional[List[Dict[str, Any]]] = None) -> Dict[str, int]:
        """Get severity distribution across reports."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}
        with self._lock:
            reports = reports or self._rg.get_history(limit=100)
            for entry in reports:
                report_id = entry.get("report_id", "")
                report = self._rg.get_report(report_id)
                if report is None:
                    continue
                summary = report.summary
                for s in counts:
                    if s == "total":
                        counts[s] = summary.get("total_findings", 0)
                    else:
                        counts[s] += summary.get(s + "_findings", 0)
            # If total is 0, count from all findings
            if counts["total"] == 0:
                for entry in reports:
                    report_id = entry.get("report_id", "")
                    report = self._rg.get_report(report_id)
                    if report is None:
                        continue
                    vulns = report.sections.get("vulnerabilities", [])
                    for f in vulns:
                        sev = f.get("severity", "low")
                        if sev in counts:
                            counts[sev] += 1
                counts["total"] = sum(counts[s] for s in ["critical", "high", "medium", "low", "info"])
        return counts

    def exposure_trend(self, reports: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Get exposure trend data."""
        with self._lock:
            reports = reports or self._rg.get_history(limit=50)
            exposed_over_time = []
            for entry in reports:
                report_id = entry.get("report_id", "")
                report = self._rg.get_report(report_id)
                if report is None:
                    continue
                s = report.summary
                exposed_over_time.append({
                    "timestamp": entry.get("created_at", 0),
                    "exposed_services": s.get("exposed_services", 0),
                })
            exposed_over_time.sort(key=lambda x: x["timestamp"])
            return {
                "trend_data": exposed_over_time,
                "current": exposed_over_time[-1] if exposed_over_time else {"timestamp": 0, "exposed_services": 0},
            }

    def remediation_progress(self) -> Dict[str, Any]:
        """Get remediation progress."""
        with self._lock:
            stats = self._rt.stats()
            return {
                "total_remediations": stats.get("total_records", 0),
                "resolved": stats.get("by_status", {}).get("resolved", 0),
                "in_progress": stats.get("by_status", {}).get("in_progress", 0),
                "open": stats.get("by_status", {}).get("open", 0),
                "resolution_rate": round(
                    stats.get("by_status", {}).get("resolved", 0) / max(1, stats.get("total_records", 1)) * 100, 1
                ),
            }

    def asset_exposure(self, reports: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """Get asset exposure summary."""
        with self._lock:
            reports = reports or self._rg.get_history(limit=50)
            exposed_assets = 0
            total_assets = 0
            for entry in reports:
                report_id = entry.get("report_id", "")
                report = self._rg.get_report(report_id)
                if report is None:
                    continue
                assets = report.sections.get("assets", [])
                total_assets += len(assets)
                exposed_assets += sum(1 for a in assets if a.get("exposed", False))
            return {
                "total_assets": total_assets,
                "exposed_assets": exposed_assets,
                "exposure_percentage": round(exposed_assets / max(1, total_assets) * 100, 1),
            }


# ---------------------------------------------------------------------------
# Report Manager (API Integration)
# ---------------------------------------------------------------------------

class ReportManager:
    """API integration for retrieving reports, findings, assets, metrics.

    Provides programmatic access to:
    - Reports
    - Findings
    - Assets
    - Metrics
    """

    def __init__(self, report_generator: ReportGenerator,
                 knowledge_base: KnowledgeBase,
                 remediation_tracker: RemediationTracker,
                 evidence_manager: EvidenceManager,
                 intelligence_search: IntelligenceSearch):
        self._rg = report_generator
        self._kb = knowledge_base
        self._rt = remediation_tracker
        self._em = evidence_manager
        self._search = intelligence_search

    def get_report(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve a report by ID."""
        report = self._rg.get_report(report_id)
        if report is None:
            return None
        return report.to_dict()

    def list_reports(self, limit: int = 50) -> List[Dict[str, Any]]:
        """List recent reports."""
        history = self._rg.get_history(limit=limit)
        return history

    def get_findings(self, report_id: Optional[str] = None,
                     asset: Optional[str] = None,
                     severity: Optional[SeverityLevel] = None,
                     limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve findings with filters."""
        results = []
        if report_id:
            report = self._rg.get_report(report_id)
            if report is None:
                return []
            reports = [report]
        else:
            reports = []
            for entry in self._rg.get_history(limit=500):
                r = self._rg.get_report(entry.get("report_id", ""))
                if r is not None:
                    reports.append(r)
        for report in reports:
            vulns = report.sections.get("vulnerabilities", [])
            for f in vulns:
                if asset and f.get("affected_asset") != asset:
                    continue
                if severity and f.get("severity") != severity.value:
                    continue
                results.append({
                    "finding_id": f.get("finding_id", ""),
                    "title": f.get("title", ""),
                    "severity": f.get("severity", ""),
                    "asset": f.get("affected_asset", ""),
                    "description": f.get("description", ""),
                    "remediation": f.get("remediation", ""),
                    "confidence": f.get("confidence", 1.0),
                    "status": f.get("status", "open"),
                })
                if len(results) >= limit:
                    break
            if len(results) >= limit:
                break
        return results

    def get_assets(self, report_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """Retrieve assets."""
        results = []
        if report_id:
            report = self._rg.get_report(report_id)
            if report is None:
                return []
            reports = [report]
        else:
            reports = []
            for entry in self._rg.get_history(limit=500):
                r = self._rg.get_report(entry.get("report_id", ""))
                if r is not None:
                    reports.append(r)
        for report in reports:
            assets = report.sections.get("assets", [])
            for a in assets:
                results.append({
                    "asset_id": a.get("asset_id", ""),
                    "name": a.get("name", "") or a.get("value", ""),
                    "asset_type": a.get("asset_type", ""),
                    "technologies": a.get("technologies", []),
                    "risk_score": a.get("risk_score", 0.0),
                })
                if len(results) >= limit:
                    break
            if len(results) >= limit:
                break
        return results

    def get_metrics(self) -> Dict[str, Any]:
        """Get overall metrics."""
        return {
            "templates": self._kb.stats().get("templates_registered", 0),
            "remediation_records": self._rt.stats().get("total_records", 0),
            "evidence_items": self._em.stats().get("total_evidence_items", 0),
        }

    def search(self, keyword: str, search_type: str = "findings",
               asset: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        """General search."""
        if search_type == "findings":
            return self._search.search_findings(keyword, asset=asset, limit=limit)
        elif search_type == "assets":
            return self._search.search_assets(keyword, limit=limit)
        elif search_type == "remediation":
            return self._search.search_remediation(keyword, limit=limit)
        elif search_type == "history":
            return self._search.search_history(keyword, limit=limit)
        return []


# ---------------------------------------------------------------------------
# Professional Reporting Manager (orchestrator)
# ---------------------------------------------------------------------------

class ProfessionalReportingManager:
    """Orchestrates the full professional reporting and knowledge management layer.

    Flow:
    Validated Findings → Knowledge Management → Reports + Dashboards + API
    """

    def __init__(self, storage_dir: Optional[str] = None):
        self.report_generator = ReportGenerator(storage_dir=storage_dir)
        self.knowledge_base = KnowledgeBase()
        self.remediation_tracker = RemediationTracker()
        self.evidence_manager = EvidenceManager()
        self.intelligence_search = IntelligenceSearch(
            self.knowledge_base,
            self.remediation_tracker,
            self.evidence_manager,
            self.report_generator,
        )
        self.risk_dashboard = RiskDashboard(
            self.report_generator,
            self.remediation_tracker,
            self.knowledge_base,
        )
        self.report_manager = ReportManager(
            self.report_generator,
            self.knowledge_base,
            self.remediation_tracker,
            self.evidence_manager,
            self.intelligence_search,
        )
        self._lock = threading.RLock()

    def add_finding_knowledge(self, template: FindingKnowledgeTemplate) -> None:
        """Add a finding knowledge template."""
        self.knowledge_base.register_template(template)

    def create_remediation(self, finding_id: str, assigned_owner: str = "") -> RemediationRecord:
        """Create a remediation record for a finding."""
        return self.remediation_tracker.create_record(finding_id, assigned_owner)

    def update_remediation(self, finding_id: str, status: str,
                           resolution_evidence: str = "",
                           notes: Optional[List[str]] = None) -> Optional[RemediationRecord]:
        """Update remediation status."""
        return self.remediation_tracker.update_status(finding_id, status, resolution_evidence, notes)

    def add_evidence(self, assessment_id: str, asset_id: str, finding_id: str,
                     evidence: EvidenceItem) -> None:
        """Add evidence for a finding."""
        self.evidence_manager.add(assessment_id, asset_id, finding_id, evidence)

    def generate_report(self, target: str, **kwargs) -> Report:
        """Generate a report."""
        report = self.report_generator.generate(target, **kwargs)
        # Record in knowledge base
        self.knowledge_base.add_history({
            "report_id": report.report_id,
            "target": target,
            "risk_score": report.risk_score,
            "timestamp": report.created_at,
        })
        return report

    def compare_reports(self, previous: Report, current: Report) -> ReportComparison:
        """Compare two reports."""
        return self.report_generator.compare(previous, current)

    def export_report(self, report: Report, fmt: ExportFormat,
                      output_path: Optional[str] = None) -> str:
        """Export a report."""
        return self.report_generator.export(report, fmt, output_path)

    def get_dashboard(self) -> Dict[str, Any]:
        """Get risk dashboard data."""
        return {
            "severity_distribution": self.risk_dashboard.severity_distribution(),
            "exposure_trend": self.risk_dashboard.exposure_trend(),
            "remediation_progress": self.risk_dashboard.remediation_progress(),
            "asset_exposure": self.risk_dashboard.asset_exposure(),
        }

    def stats(self) -> Dict[str, Any]:
        return {
            "knowledge_base": self.knowledge_base.stats(),
            "remediation_tracker": self.remediation_tracker.stats(),
            "evidence_manager": self.evidence_manager.stats(),
            "report_generator": {
                "templates": len(self.report_generator.list_templates()),
                "history": len(self.report_generator.get_history()),
            },
        }


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_professional_reporting_manager(storage_dir: Optional[str] = None) -> ProfessionalReportingManager:
    return ProfessionalReportingManager(storage_dir=storage_dir)


def create_knowledge_base(**kwargs) -> KnowledgeBase:
    return KnowledgeBase(**kwargs)


def create_remediation_tracker() -> RemediationTracker:
    return RemediationTracker()


def create_evidence_manager() -> EvidenceManager:
    return EvidenceManager()


def create_intelligence_search(kb: KnowledgeBase, rt: RemediationTracker,
                               em: EvidenceManager, rg: ReportGenerator) -> IntelligenceSearch:
    return IntelligenceSearch(kb, rt, em, rg)


def create_risk_dashboard(rg: ReportGenerator, rt: RemediationTracker,
                          kb: KnowledgeBase) -> RiskDashboard:
    return RiskDashboard(rg, rt, kb)


def create_report_manager(rg: ReportGenerator, kb: KnowledgeBase, rt: RemediationTracker,
                          em: EvidenceManager, search: IntelligenceSearch) -> ReportManager:
    return ReportManager(rg, kb, rt, em, search)


__all__ = [
    "FindingKnowledgeTemplate", "KnowledgeBase", "RemediationRecord",
    "RemediationTracker", "EvidenceManager", "IntelligenceSearch",
    "RiskDashboard", "ReportManager", "ProfessionalReportingManager",
    "create_professional_reporting_manager", "create_knowledge_base",
    "create_remediation_tracker", "create_evidence_manager",
    "create_intelligence_search", "create_risk_dashboard",
    "create_report_manager",
]
