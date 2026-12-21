"""Detection orchestrator — scope-aware scheduling and execution.

The orchestrator is the entry point for running an assessment. It selects
engines based on scope and target type, executes them through the
EngineManager, collects normalized results, and hands them to the
intelligence layer for correlation.

Engines never control the workflow — the orchestrator does.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from .contracts import (
    EngineExecutionContext,
    EngineType,
)
from .findings_lifecycle import FindingState, FindingsLifecycle
from .intelligence_layer import IntelligenceLayer
from .manager import EngineManager
from .result_model import UnifiedSecurityResult
from .validation_framework import ValidationFramework


@dataclass
class AssessmentScope:
    """Defines what is in scope for an assessment."""

    targets: list[str] = field(default_factory=list)  # domains, IPs, URLs
    include_subdomains: bool = True
    include_ports: list[int] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    max_concurrent_engines: int = 5
    timeout_seconds: int = 600
    engine_types: set[EngineType] | None = None  # None = all
    tags: set[str] = field(default_factory=set)


@dataclass
class AssessmentResult:
    """Outcome of a full assessment run."""

    assessment_id: str
    scope: AssessmentScope
    engine_results: dict[str, list[UnifiedSecurityResult]] = field(
        default_factory=dict
    )
    unified_results: list[UnifiedSecurityResult] = field(default_factory=list)
    intelligence_report: Any | None = None
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    completed_at: datetime | None = None
    status: str = "running"  # running | completed | failed | cancelled
    error: str | None = None


class DetectionOrchestrator:
    """Orchestrates assessment workflows across registered engines."""

    def __init__(self,
                 manager: EngineManager,
                 intelligence: IntelligenceLayer | None = None,
                 validation: ValidationFramework | None = None):
        self.manager = manager
        self.intelligence = intelligence or IntelligenceLayer()
        self.validation = validation or ValidationFramework()
        self.lifecycle = FindingsLifecycle()
        self._assessments: dict[str, AssessmentResult] = {}

    async def assess(self, scope: AssessmentScope,
                     assessment_id: str | None = None) -> AssessmentResult:
        """Run a full assessment: select engines, execute, correlate, validate."""
        aid = assessment_id or f"assess-{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"
        result = AssessmentResult(assessment_id=aid, scope=scope)
        self._assessments[aid] = result

        try:
            engines = self._select_engines(scope)
            if not engines:
                result.status = "completed"
                result.completed_at = datetime.now(UTC)
                result.intelligence_report = self.intelligence.correlate([])
                return result

            # Execute engines concurrently (bounded by max_concurrent_engines)
            semaphore = asyncio.Semaphore(scope.max_concurrent_engines)

            async def run_one(reg) -> tuple[str, list[UnifiedSecurityResult]]:
                async with semaphore:
                    context = EngineExecutionContext(
                        execution_id=f"{aid}-{reg.engine.engine_id}",
                        targets=list(scope.targets),
                        scope={},
                        mode="active" if scope.include_subdomains else "passive",
                        max_runtime_seconds=scope.timeout_seconds,
                        metadata={
                            "include_subdomains": scope.include_subdomains,
                            "include_ports": list(scope.include_ports),
                        },
                    )
                    try:
                        engine_result = await self.manager.execute_engine(
                            reg.engine.engine_id, context
                        )
                        normalized = self._normalize(engine_result, reg.engine)
                        return reg.engine.engine_id, normalized
                    except Exception:
                        # One engine failure must not crash the assessment
                        return reg.engine.engine_id, []

            engine_regs = [reg for reg in engines if reg.enabled]
            outcomes = await asyncio.gather(
                *[run_one(reg) for reg in engine_regs],
                return_exceptions=True,
            )

            for outcome in outcomes:
                if isinstance(outcome, BaseException):
                    continue
                engine_id, normalized = outcome
                result.engine_results[engine_id] = normalized
                result.unified_results.extend(normalized)

            # Correlation & intelligence
            self.intelligence.register_results(result.unified_results)
            result.intelligence_report = self.intelligence.correlate(
                result.unified_results
            )

            # Validation
            decisions = self.validation.apply_to_all(result.unified_results)
            for decision in decisions:
                res = next(
                    (r for r in result.unified_results
                     if r.result_id == decision.result_id), None
                )
                if res is not None:
                    res.validation_status = decision.status
                    res.confidence_score = decision.score

            # Lifecycle: register every result and transition to CORRELATED
            for res in result.unified_results:
                self.lifecycle.register(res)
                self.lifecycle.transition(
                    res.result_id,
                    FindingState.CORRELATED,
                    actor="orchestrator",
                    reason="discovered by engine",
                )

            result.status = "completed"
            result.completed_at = datetime.now(UTC)

        except asyncio.CancelledError:
            result.status = "cancelled"
            result.completed_at = datetime.now(UTC)
            raise
        except Exception as exc:
            result.status = "failed"
            result.completed_at = datetime.now(UTC)
            result.error = str(exc)
            raise

        return result

    def get_assessment(self, assessment_id: str) -> AssessmentResult | None:
        return self._assessments.get(assessment_id)

    def list_assessments(self) -> list[AssessmentResult]:
        return list(self._assessments.values())

    # -- internal ------------------------------------------------------
    def _select_engines(self, scope: AssessmentScope) -> list[Any]:
        if scope.engine_types is not None:
            # filter by type handled below
            pass
        candidates = self.manager.list_engines(enabled_only=True)
        selected = []
        for reg in candidates:
            if scope.engine_types is not None \
                    and reg.descriptor.engine_type not in scope.engine_types:
                continue
            if scope.tags and not (scope.tags & reg.tags):
                continue
            selected.append(reg)
        selected.sort(key=lambda r: -r.priority)
        return selected

    def _normalize(self, engine_result: Any, engine: Any
                   ) -> list[UnifiedSecurityResult]:
        """Convert an engine's raw result into UnifiedSecurityResult list."""
        import uuid

        from .result_model import (
            ConfidenceLevel,
            Severity,
            UnifiedSecurityResult,
        )

        results: list[UnifiedSecurityResult] = []
        raw = getattr(engine_result, "raw_results", None) or []
        if not isinstance(raw, list):
            raw = [raw]

        for item in raw:
            if isinstance(item, UnifiedSecurityResult):
                results.append(item)
                continue
            if isinstance(item, dict):
                results.append(self._from_dict(item, engine))
                continue
            # Fallback: wrap unknown object as a generic finding
            results.append(UnifiedSecurityResult(
                result_id=str(uuid.uuid4()),
                engine_id=engine.engine_id,
                engine_name=engine.name,
                engine_type=engine.engine_type.value,
                title=str(getattr(item, "title", item)),
                description=str(getattr(item, "description", "")),
                severity=Severity.INFO,
                confidence=ConfidenceLevel.LOW,
                raw_output=item.__dict__ if hasattr(item, "__dict__")
                          else {"value": str(item)},
            ))
        return results

    @staticmethod
    def _from_dict(item: dict[str, Any], engine: Any
                   ) -> UnifiedSecurityResult:
        import uuid

        from .result_model import (
            Asset,
            ConfidenceLevel,
            Endpoint,
            Evidence,
            EvidenceType,
            Severity,
            Technology,
            UnifiedSecurityResult,
            ValidationStatus,
        )

        asset = None
        if item.get("asset"):
            a = item["asset"]
            asset = Asset(
                asset_id=a.get("asset_id", str(uuid.uuid4())),
                asset_type=a.get("asset_type", "unknown"),
                value=a.get("value", ""),
            )
        endpoint = None
        ep = item.get("endpoint")
        if ep:
            if isinstance(ep, dict):
                endpoint = Endpoint(
                    endpoint_id=ep.get("endpoint_id", str(uuid.uuid4())),
                    url=ep.get("url", ""),
                    method=ep.get("method", "GET"),
                    host=ep.get("host"),
                    port=ep.get("port"),
                    path=ep.get("path"),
                    scheme=ep.get("scheme"),
                )
            else:
                # Endpoint passed as a plain URL string
                endpoint = Endpoint(endpoint_id=str(uuid.uuid4()), url=str(ep))
        technology = None
        if item.get("technology"):
            t = item["technology"]
            technology = Technology(
                name=t.get("name", ""),
                version=t.get("version"),
                category=t.get("category"),
                confidence=t.get("confidence", 0.0),
                evidence=t.get("evidence", []),
            )
        evidence: list[Evidence] = []
        ev_raw = item.get("evidence", [])
        if isinstance(ev_raw, str):
            ev_raw = [{"description": ev_raw, "evidence_type": "other"}]
        elif isinstance(ev_raw, dict):
            ev_raw = [ev_raw]
        elif isinstance(ev_raw, list) and ev_raw and isinstance(ev_raw[0], str):
            ev_raw = [{"description": s, "evidence_type": "other"}
                       for s in ev_raw]
        for ev in ev_raw:
            evidence.append(Evidence(
                evidence_id=ev.get("evidence_id", str(uuid.uuid4())),
                evidence_type=EvidenceType(ev.get("evidence_type", "other")),
                description=ev.get("description", ""),
                content=ev.get("content"),
                source_engine=ev.get("source_engine", engine.engine_id),
            ))

        return UnifiedSecurityResult(
            result_id=item.get("result_id", str(uuid.uuid4())),
            engine_id=engine.engine_id,
            engine_name=engine.name,
            engine_type=engine.engine_type.value,
            title=item.get("title", ""),
            description=item.get("description", ""),
            asset=asset,
            endpoint=endpoint,
            technology=technology,
            severity=Severity(item.get("severity", "info")),
            confidence=ConfidenceLevel(item.get("confidence", "low")),
            confidence_score=float(item.get("confidence_score", 0.0)),
            evidence=evidence,
            validation_status=ValidationStatus(
                item.get("validation_status", "unvalidated")
            ),
            risk_score=float(item.get("risk_score", 0.0)),
            related_results=list(item.get("related_results", [])),
            reasoning=item.get("reasoning"),
            remediation=item.get("remediation"),
            raw_output=item,
        )
