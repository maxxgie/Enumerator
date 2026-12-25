"""Bridge: findings pipeline + validation engine ⇄ database + task queue.

Connects the new platform modules (``FindingPipeline`` and
``ValidationEngineLayer``) to the existing database layer (``Database``) and
the durable task queue (``TaskQueue``). Candidate detections flow:

1. A detection records a candidate via ``FindingLifecycle.submit`` (DB row
   ``vuln_candidates`` + ``finding.candidate_created`` event).
2. ``FindingsPipelineBridge.attach_to_bus`` hears the event and enqueues a
   ``findings.process_candidate`` task on the durable queue.
3. The worker runs the handler: loads the candidate from the database, runs
   the ``ValidationEngineLayer`` validators, promotes the candidate through
   the ``FindingPipeline`` and persists the resulting finding with
   ``Database.create_finding_from_candidate``.
4. The candidate status is updated and ``finding.confirmed`` is published.

All state that matters is persisted through existing tables; the in-memory
pipeline is an index over the database findings, not a second source of truth.
"""

from __future__ import annotations

import json
import logging
import threading
import uuid
from typing import Any

from ...core.db import Database
from ..contracts.events import (
    DEFAULT_BUS,
    FINDING_CANDIDATE_CREATED,
    FINDING_CONFIDENCE_UPDATED,
    FINDING_CONFIRMED,
    VALIDATION_REQUESTED,
    PlatformEventBus,
)
from ..contracts.lifecycle import FindingLifecycle
from .findings_intelligence import (
    CandidateFinding,
    Evidence,
    FindingCategory,
    FindingPipeline,
    FindingSeverity,
    FindingStatus,
    create_finding_pipeline,
)
from .tasks import TaskQueue
from .validation_engine_layer import (
    ValidationEngineLayer,
    ValidationPriority,
    ValidationResult,
    ValidationType,
    create_validation_engine_layer,
)

logger = logging.getLogger("enumerator.infra.findings_bridge")

TASK_PROCESS_CANDIDATE = "findings.process_candidate"
TASK_VALIDATE_CANDIDATE = "findings.validate_candidate"

_CONFIDENCE_TO_FLOAT = {"low": 0.3, "medium": 0.5, "high": 0.7, "critical": 0.9}
_SEVERITY_BY_CONFIDENCE = {
    "low": FindingSeverity.LOW,
    "medium": FindingSeverity.MEDIUM,
    "high": FindingSeverity.HIGH,
    "critical": FindingSeverity.CRITICAL,
}
_CLASS_CATEGORY_MAP = (
    ("xss", FindingCategory.INJECTION),
    ("sqli", FindingCategory.INJECTION),
    ("injection", FindingCategory.INJECTION),
    ("ssrf", FindingCategory.INJECTION),
    ("csrf", FindingCategory.INJECTION),
    ("header", FindingCategory.SECURITY_HEADER),
    ("cors", FindingCategory.SECURITY_HEADER),
    ("auth", FindingCategory.AUTHENTICATION),
    ("login", FindingCategory.AUTHENTICATION),
    ("access", FindingCategory.AUTHORIZATION),
    ("idor", FindingCategory.AUTHORIZATION),
    ("privilege", FindingCategory.AUTHORIZATION),
    ("crypto", FindingCategory.WEAK_CRYPTO),
    ("tls", FindingCategory.WEAK_CRYPTO),
    ("ssl", FindingCategory.WEAK_CRYPTO),
    ("credential", FindingCategory.DEFAULT_CREDENTIALS),
    ("outdated", FindingCategory.OUTDATED_COMPONENT),
    ("version", FindingCategory.OUTDATED_COMPONENT),
    ("exposure", FindingCategory.EXPOSURE),
    ("storage", FindingCategory.EXPOSURE),
    ("bucket", FindingCategory.EXPOSURE),
    ("disclosure", FindingCategory.INFORMATION_DISCLOSURE),
    ("leak", FindingCategory.INFORMATION_DISCLOSURE),
    ("misconfig", FindingCategory.MISCONFIGURATION),
    ("config", FindingCategory.MISCONFIGURATION),
    ("network", FindingCategory.NETWORK),
    ("port", FindingCategory.NETWORK),
    ("dns", FindingCategory.NETWORK),
)


def _category_for_class(vuln_class: str) -> FindingCategory:
    lowered = (vuln_class or "").lower()
    for needle, category in _CLASS_CATEGORY_MAP:
        if needle in lowered:
            return category
    return FindingCategory.VULNERABILITY if lowered else FindingCategory.OTHER


def _confidence_float(value: Any, default: float = 0.5) -> float:
    """Normalise a confidence value (label, float, numeric string) to 0..1."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        val = float(value)
        # numeric values stored in the DB may be 0..100
        return round(val / 100.0 if val > 1.0 else val, 3)
    label = str(value or "").strip().lower()
    if label in _CONFIDENCE_TO_FLOAT:
        return _CONFIDENCE_TO_FLOAT[label]
    try:
        val = float(label)
        return round(val / 100.0 if val > 1.0 else val, 3)
    except (TypeError, ValueError):
        return default


class FindingsPipelineBridge:
    """Connects findings pipeline and validation engine to DB + task queue."""

    def __init__(self, db: Database, task_queue: TaskQueue | None = None,
                 pipeline: FindingPipeline | None = None,
                 validation_engine: ValidationEngineLayer | None = None,
                 bus: PlatformEventBus | None = None,
                 lifecycle: FindingLifecycle | None = None,
                 queue_name: str = "gui"):
        self.db = db
        self.queue = task_queue or TaskQueue(db)
        self.pipeline = pipeline or create_finding_pipeline()
        self.validation_engine = validation_engine or create_validation_engine_layer()
        self.bus = bus or DEFAULT_BUS
        self.lifecycle = lifecycle or FindingLifecycle(db, self.bus)
        self.queue_name = queue_name

        self._lock = threading.RLock()
        self._program_for_candidate: dict[str, int] = {}
        self._pipeline_candidate_for_db: dict[tuple, str] = {}
        self._db_finding_for_pipeline: dict[str, int] = {}
        self._attached = False

        # Persist every finding the pipeline creates, even when the pipeline is
        # driven directly (not only through the task handlers).
        self.pipeline.on_finding_created(self._on_finding_created)

    # -- task handlers -------------------------------------------------------

    def register_task_handlers(self, handlers: dict | None = None,
                               worker: Any = None) -> dict:
        """Register the findings task handlers on a dict or a TaskWorker."""
        if handlers is None:
            handlers = {}
        handlers[TASK_PROCESS_CANDIDATE] = self._handle_process_candidate
        handlers[TASK_VALIDATE_CANDIDATE] = self._handle_validate_candidate
        if worker is not None and hasattr(worker, "register"):
            worker.register(TASK_PROCESS_CANDIDATE, self._handle_process_candidate)
            worker.register(TASK_VALIDATE_CANDIDATE, self._handle_validate_candidate)
        return handlers

    def _handle_process_candidate(self, payload: dict) -> dict:
        program_id = payload.get("program_id")
        candidate_id = payload.get("candidate_id")
        if program_id is None or candidate_id is None:
            return {"status": "error",
                    "error": "program_id and candidate_id are required"}
        return self.process_candidate_id(int(program_id), int(candidate_id))

    def _handle_validate_candidate(self, payload: dict) -> dict:
        program_id = payload.get("program_id")
        candidate_id = payload.get("candidate_id")
        if program_id is None or candidate_id is None:
            return {"status": "error",
                    "error": "program_id and candidate_id are required"}
        return self.validate_candidate_id(int(program_id), int(candidate_id))

    # -- event bus wiring ----------------------------------------------------

    def attach_to_bus(self, bus: PlatformEventBus | None = None) -> FindingsPipelineBridge:
        """Subscribe to candidate/validation events and queue tasks for them."""
        if self._attached:
            return self
        target_bus = bus or self.bus
        self.bus = target_bus

        def on_candidate_created(event) -> None:
            data = event.data or {}
            candidate_id = data.get("candidate_id")
            program_id = event.program_id or data.get("program_id")
            if candidate_id is None or not program_id:
                return
            try:
                self.enqueue_process(int(program_id), int(candidate_id))
            except Exception as exc:
                logger.warning("failed to enqueue candidate %s: %s",
                               candidate_id, exc)

        def on_validation_requested(event) -> None:
            data = event.data or {}
            candidate_id = data.get("candidate_id")
            program_id = event.program_id or data.get("program_id")
            if candidate_id is None or not program_id:
                return
            try:
                self.enqueue_validate(int(program_id), int(candidate_id))
            except Exception as exc:
                logger.warning("failed to enqueue validation for %s: %s",
                               candidate_id, exc)

        on_candidate_created._module = "findings_bridge"  # type: ignore[attr-defined]
        on_validation_requested._module = "findings_bridge"  # type: ignore[attr-defined]
        # Replace any previous bridge's subscriptions on this bus so repeated
        # app/worker construction in one process does not double-enqueue.
        try:
            target_bus.unsubscribe_module("findings_bridge")
        except Exception:
            pass
        target_bus.subscribe(FINDING_CANDIDATE_CREATED, on_candidate_created)
        target_bus.subscribe(VALIDATION_REQUESTED, on_validation_requested)
        self._attached = True
        return self

    # -- queue submission ----------------------------------------------------

    def enqueue_process(self, program_id: int, candidate_id: int) -> int:
        """Queue a candidate for full validation + promotion."""
        return self.queue.enqueue(
            TASK_PROCESS_CANDIDATE,
            {"program_id": int(program_id), "candidate_id": int(candidate_id)},
            queue=self.queue_name,
            program_id=int(program_id),
        )

    def enqueue_validate(self, program_id: int, candidate_id: int) -> int:
        """Queue a candidate for validation only."""
        return self.queue.enqueue(
            TASK_VALIDATE_CANDIDATE,
            {"program_id": int(program_id), "candidate_id": int(candidate_id)},
            queue=self.queue_name,
            program_id=int(program_id),
        )

    # -- candidate creation --------------------------------------------------

    def submit_candidate(self, program_id: int, vuln_class: str,
                         location: str = "", *, title: str = "",
                         severity: str = "medium", confidence: str = "low",
                         rule: str = "", source_module: str = "",
                         asset_id: int | None = None,
                         enqueue: bool = True) -> dict:
        """Record a detection as a DB candidate and optionally queue it."""
        source = source_module or "findings_bridge"
        result = self.lifecycle.submit(
            int(program_id), source, vuln_class, location=location,
            confidence=confidence, asset_id=asset_id,
        )
        candidate_id = result.get("candidate_id")
        task_id = None
        if enqueue and candidate_id is not None:
            try:
                task_id = self.enqueue_process(int(program_id), int(candidate_id))
            except Exception as exc:
                logger.warning("failed to enqueue candidate %s: %s",
                               candidate_id, exc)
        return {**result, "task_id": task_id, "program_id": int(program_id),
                "title": title or f"{vuln_class} at {location}",
                "severity": severity}

    # -- per-candidate processing -------------------------------------------

    def _db_candidate(self, program_id: int, candidate_id: int) -> dict | None:
        try:
            row = self.db.get_vuln_candidate(int(program_id), int(candidate_id))
        except Exception as exc:
            logger.warning("candidate lookup failed (%s/%s): %s",
                           program_id, candidate_id, exc)
            return None
        return row

    def _candidate_finding(self, row: dict, program_id: int) -> CandidateFinding:
        """Build a CandidateFinding from a database candidate row."""
        db_id = row.get("id")
        vuln_class = str(row.get("class") or row.get("vuln_class")
                         or row.get("category") or "unknown")
        location = str(row.get("location") or row.get("affected_asset")
                       or row.get("asset") or "")
        confidence_label = str(row.get("confidence") or "low").lower()
        confidence = _confidence_float(row.get("confidence"), 0.3)
        severity_value = row.get("severity")
        if isinstance(severity_value, str):
            try:
                severity = FindingSeverity(severity_value.lower())
            except ValueError:
                severity = _SEVERITY_BY_CONFIDENCE.get(confidence_label,
                                                       FindingSeverity.MEDIUM)
        elif isinstance(severity_value, FindingSeverity):
            severity = severity_value
        else:
            severity = _SEVERITY_BY_CONFIDENCE.get(confidence_label,
                                                   FindingSeverity.MEDIUM)

        candidate_id = str(row.get("candidate_id") or "")
        if not candidate_id:
            candidate_id = (f"db-{int(program_id)}-{int(db_id)}"
                            if db_id is not None else f"cand-{uuid.uuid4().hex[:12]}")

        evidence: list[Evidence] = []
        raw_evidence = row.get("evidence")
        if isinstance(raw_evidence, list) and raw_evidence:
            for item in raw_evidence:
                if isinstance(item, Evidence):
                    evidence.append(item)
                elif isinstance(item, dict):
                    evidence.append(Evidence(
                        source_engine=str(item.get("source_engine")
                                          or row.get("rule") or "unknown"),
                        detection_type=str(item.get("detection_type")
                                           or vuln_class),
                        data=str(item.get("data") or json.dumps(item,
                                                               default=str)),
                        confidence=float(item.get("confidence", confidence) or confidence),
                    ))
        if not evidence:
            fingerprint = f"{vuln_class}:{location}:{row.get('rule', '')}"
            evidence.append(Evidence(
                source_engine=str(row.get("source_engine")
                                  or row.get("rule") or "unknown"),
                detection_type=vuln_class,
                data=json.dumps({
                    "candidate_id": db_id,
                    "class": vuln_class,
                    "location": location,
                    "rule": row.get("rule", ""),
                    "confidence": confidence_label,
                }, default=str),
                fingerprint=fingerprint,
                confidence=confidence,
            ))

        return CandidateFinding(
            candidate_id=candidate_id,
            title=str(row.get("title") or f"{vuln_class} at {location}"),
            description=str(row.get("description") or ""),
            category=_category_for_class(vuln_class),
            vulnerability_type=vuln_class,
            source_engine=str(row.get("source_engine")
                              or row.get("rule") or "unknown"),
            affected_asset=location,
            affected_endpoint=location,
            raw_output=str(row.get("rule") or ""),
            evidence=evidence,
            initial_severity=severity,
            initial_confidence=confidence,
        )

    def _validation_context(self, row: dict) -> dict[str, Any]:
        """Derive ValidationEngineLayer context flags from DB evidence."""
        candidate_id = row.get("id")
        evidence_rows: list = []
        payloads: list = []
        if candidate_id is not None:
            try:
                evidence_rows = self.db.list_vuln_evidence(int(candidate_id)) or []
            except Exception:
                evidence_rows = []
            try:
                payloads = self.db.list_vuln_payloads(int(candidate_id), limit=50) or []
            except Exception:
                payloads = []
        confidence_label = str(row.get("confidence") or "low").lower()
        evidence_count = max(1, len(evidence_rows)) + (1 if payloads else 0)
        location = str(row.get("location") or "")
        return {
            # vulnerability checks
            "version_affected": bool(evidence_rows),
            "component_present": bool(row.get("class")),
            "poc_available": bool(payloads or evidence_rows),
            "config_vulnerable": confidence_label in (
                "medium", "high", "critical"),
            "multiple_sources": (len(evidence_rows) > 1
                                 or confidence_label in ("high", "critical")),
            # evidence checks
            "evidence_count": evidence_count,
            "has_request": bool(payloads),
            "has_response": bool(payloads),
            "has_fingerprint": candidate_id is not None,
            "evidence_consistent": True,
            # asset checks
            "dns_exists": bool(location),
            "http_reachable": bool(location),
            "in_scope": True,
        }

    def _run_validation(self, row: dict, candidate: CandidateFinding,
                        program_id: int) -> dict[str, Any]:
        context = self._validation_context(row)
        job_id = self.validation_engine.submit_job(
            target=candidate,
            target_id=str(row.get("id") or candidate.candidate_id),
            validation_types=[ValidationType.VULNERABILITY,
                              ValidationType.EVIDENCE],
            priority=ValidationPriority.NORMAL,
            confidence_before=candidate.initial_confidence,
            context=context,
            metadata={"program_id": int(program_id),
                      "candidate_id": row.get("id")},
        )
        if not job_id:
            return {"job_id": "", "result": ValidationResult.SKIPPED.value,
                    "confidence": candidate.initial_confidence,
                    "passed": False, "attempts": 0}
        job = self.validation_engine.queue.get_job(job_id)
        if job is None:
            return {"job_id": job_id, "result": ValidationResult.SKIPPED.value,
                    "confidence": candidate.initial_confidence,
                    "passed": False, "attempts": 0}
        job = self.validation_engine.process_job(job)
        result = job.result or ValidationResult.SKIPPED
        confidence_after = round(float(job.confidence_after
                                       if job.confidence_after is not None
                                       else candidate.initial_confidence), 3)
        # A candidate is promoted when at least one validator passed/partially
        # passed, or when validation upheld a high confidence score.
        passed = (result in (ValidationResult.PASSED, ValidationResult.PARTIAL)
                  or confidence_after >= max(0.6, candidate.initial_confidence))
        try:
            self.validation_engine.queue.clear_completed()
        except Exception:
            pass
        return {
            "job_id": job.job_id,
            "result": result.value,
            "confidence": confidence_after,
            "passed": passed,
            "attempts": len(job.attempts),
        }

    def validate_candidate_id(self, program_id: int, candidate_id: int) -> dict:
        """Validate one DB candidate through the validation engine layer."""
        row = self._db_candidate(program_id, candidate_id)
        if row is None:
            return {"status": "error",
                    "error": f"unknown candidate {candidate_id} in program {program_id}"}
        candidate = self._candidate_finding(row, int(program_id))
        validation = self._run_validation(row, candidate, int(program_id))
        new_status = "validated" if validation["passed"] else "needs_manual"
        try:
            self.db.update_candidate_status(int(candidate_id), new_status)
        except Exception as exc:
            logger.warning("candidate status update failed: %s", exc)
        self.bus.publish(
            FINDING_CONFIDENCE_UPDATED, int(program_id),
            asset=str(row.get("location") or ""),
            source_module="findings_bridge",
            data={"candidate_id": int(candidate_id),
                  "status": new_status,
                  "confidence": validation["confidence"]},
        )
        return {"status": "ok", "candidate_id": int(candidate_id),
                "program_id": int(program_id), **validation}

    def process_candidate_id(self, program_id: int, candidate_id: int) -> dict:
        """Validate and promote one DB candidate into a persisted finding."""
        row = self._db_candidate(program_id, candidate_id)
        if row is None:
            return {"status": "error",
                    "error": f"unknown candidate {candidate_id} in program {program_id}"}
        candidate = self._candidate_finding(row, int(program_id))

        key = (int(program_id), int(candidate_id))
        with self._lock:
            existing_cid = self._pipeline_candidate_for_db.get(key)
            if existing_cid:
                candidate.candidate_id = existing_cid
            else:
                self._pipeline_candidate_for_db[key] = candidate.candidate_id
            self._program_for_candidate[candidate.candidate_id] = int(program_id)

        validation = self._run_validation(row, candidate, int(program_id))
        if not validation["passed"]:
            # Validation failed: do not promote; leave for manual review.
            try:
                self.db.update_candidate_status(int(candidate_id), "needs_manual")
            except Exception:
                pass
            self.bus.publish(
                FINDING_CONFIDENCE_UPDATED, int(program_id),
                asset=str(row.get("location") or ""),
                source_module="findings_bridge",
                data={"candidate_id": int(candidate_id),
                      "status": "needs_manual",
                      "confidence": validation["confidence"]},
            )
            return {"status": "failed_validation",
                    "candidate_id": int(candidate_id),
                    "program_id": int(program_id),
                    **validation}

        candidate.initial_confidence = max(
            float(validation.get("confidence") or candidate.initial_confidence),
            candidate.initial_confidence,
        )
        self.pipeline.submit_candidate(candidate)
        finding = self.pipeline.process_candidate(candidate.candidate_id)
        if finding is None:
            return {"status": "rejected", "candidate_id": int(candidate_id),
                    "program_id": int(program_id), **validation}

        db_finding_id = self._db_finding_for_pipeline.get(finding.finding_id)
        new_status = "confirmed" if finding.status == FindingStatus.CONFIRMED else "validated"
        try:
            self.db.update_candidate_status(int(candidate_id), new_status)
        except Exception:
            pass
        return {
            "status": "ok",
            "candidate_id": int(candidate_id),
            "program_id": int(program_id),
            "pipeline_finding_id": finding.finding_id,
            "finding_id": db_finding_id,
            "finding_status": finding.status.value,
            "risk_score": finding.risk_score,
            "severity": finding.severity.value,
            "candidate_status": new_status,
            **validation,
        }

    # -- pipeline persistence listeners -------------------------------------

    def _on_finding_created(self, finding) -> None:
        """Persist a pipeline finding to the DB and publish confirmed event."""
        program_id: int | None = None
        candidate_id: str | None = None
        for entry in getattr(finding, "history", []) or []:
            if entry.get("action") == "created":
                candidate_id = (entry.get("details") or {}).get("candidate_id")
                break
        if candidate_id is not None:
            with self._lock:
                program_id = self._program_for_candidate.get(candidate_id)
        if program_id is None:
            # Cannot attribute to a program; skip persistence.
            return
        with self._lock:
            if finding.finding_id in self._db_finding_for_pipeline:
                return
            self._db_finding_for_pipeline[finding.finding_id] = -1

        candidate = {
            "title": finding.title or f"{finding.vulnerability_type} finding",
            "class": finding.vulnerability_type or finding.category.value,
            "location": (finding.affected_endpoint or finding.affected_asset
                         or finding.affected_service),
            "severity": finding.severity.value,
            "confidence": finding.confidence,
        }
        status = ("confirmed" if finding.status == FindingStatus.CONFIRMED
                  else "new")
        db_finding_id = None
        try:
            db_finding_id = self.db.create_finding_from_candidate(
                int(program_id), candidate, status=status,
                actor="findings_pipeline")
        except Exception as exc:
            logger.warning("failed to persist pipeline finding %s: %s",
                           finding.finding_id, exc)
        with self._lock:
            if db_finding_id is not None:
                self._db_finding_for_pipeline[finding.finding_id] = int(db_finding_id)
            else:
                self._db_finding_for_pipeline.pop(finding.finding_id, None)
        if db_finding_id is not None:
            self.bus.publish(
                FINDING_CONFIRMED, int(program_id),
                asset=str(finding.affected_asset or ""),
                source_module="findings_bridge",
                confidence=int(round((finding.confidence or 0) * 100)),
                data={"candidate_id": candidate_id,
                      "finding_id": int(db_finding_id),
                      "pipeline_finding_id": finding.finding_id,
                      "risk_score": finding.risk_score,
                      "severity": finding.severity.value},
            )

    # -- reporting -----------------------------------------------------------

    def stats(self) -> dict:
        """Status summary: pipeline, validation engine and task queue."""
        try:
            findings = self.pipeline.list_findings()
            by_status: dict[str, int] = {}
            by_severity: dict[str, int] = {}
            for f in findings:
                by_status[f.status.value] = by_status.get(f.status.value, 0) + 1
                by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
            pipeline_stats = {"total": len(findings),
                              "by_status": by_status,
                              "by_severity": by_severity}
        except Exception as exc:
            pipeline_stats = {"total": 0, "error": str(exc)}
        try:
            validation_stats = self.validation_engine.get_stats()
        except Exception as exc:
            validation_stats = {"error": str(exc)}
        try:
            queue_stats = self.queue.stats()
        except Exception as exc:
            queue_stats = {"error": str(exc)}
        with self._lock:
            linked = len(self._db_finding_for_pipeline)
        return {"pipeline": pipeline_stats,
                "validation": validation_stats,
                "queue": queue_stats,
                "linked_findings": linked}


def create_findings_bridge(db: Database, *, task_queue: TaskQueue | None = None,
                           pipeline: FindingPipeline | None = None,
                           validation_engine: ValidationEngineLayer | None = None,
                           bus: PlatformEventBus | None = None,
                           queue_name: str = "gui",
                           attach: bool = True) -> FindingsPipelineBridge:
    bridge = FindingsPipelineBridge(
        db, task_queue=task_queue, pipeline=pipeline,
        validation_engine=validation_engine, bus=bus, queue_name=queue_name)
    if attach:
        try:
            bridge.attach_to_bus()
        except Exception as exc:
            logger.warning("findings bridge bus attach failed: %s", exc)
    return bridge


def register_findings_task_handlers(target: Any, db: Database, *,
                                    bus: PlatformEventBus | None = None,
                                    task_queue: TaskQueue | None = None,
                                    queue_name: str = "gui"
                                    ) -> FindingsPipelineBridge:
    """Create a bridge and register its handlers on a dict or TaskWorker."""
    bridge = create_findings_bridge(db, task_queue=task_queue, bus=bus,
                                    queue_name=queue_name)
    if isinstance(target, dict):
        bridge.register_task_handlers(target)
    elif hasattr(target, "register"):
        bridge.register_task_handlers(worker=target)
    return bridge


__all__ = [
    "TASK_PROCESS_CANDIDATE",
    "TASK_VALIDATE_CANDIDATE",
    "FindingsPipelineBridge",
    "create_findings_bridge",
    "register_findings_task_handlers",
]
