"""Findings lifecycle — state machine for findings.

Tracks each finding through discovery → validation → confirmation →
remediation/suppression. Ensures detection never automatically becomes a
confirmed vulnerability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from .result_model import UnifiedSecurityResult, ValidationStatus


class FindingState(Enum):
    DISCOVERED = "discovered"
    CORRELATED = "correlated"
    VALIDATION_PENDING = "validation_pending"
    VALIDATED = "validated"
    FALSE_POSITIVE = "false_positive"
    SUPPRESSED = "suppressed"
    REMEDIATED = "remediated"
    REOPENED = "reopened"


# Valid state transitions
_TRANSITIONS: dict[FindingState, set[FindingState]] = {
    FindingState.DISCOVERED: {
        FindingState.CORRELATED,
        FindingState.VALIDATION_PENDING,
        FindingState.FALSE_POSITIVE,
        FindingState.SUPPRESSED,
    },
    FindingState.CORRELATED: {
        FindingState.VALIDATION_PENDING,
        FindingState.FALSE_POSITIVE,
        FindingState.SUPPRESSED,
    },
    FindingState.VALIDATION_PENDING: {
        FindingState.VALIDATED,
        FindingState.FALSE_POSITIVE,
        FindingState.SUPPRESSED,
        FindingState.DISCOVERED,
    },
    FindingState.VALIDATED: {
        FindingState.REMEDIATED,
        FindingState.REOPENED,
        FindingState.SUPPRESSED,
    },
    FindingState.FALSE_POSITIVE: {
        FindingState.REOPENED,
    },
    FindingState.SUPPRESSED: {
        FindingState.REOPENED,
    },
    FindingState.REMEDIATED: {
        FindingState.REOPENED,
    },
    FindingState.REOPENED: {
        FindingState.VALIDATION_PENDING,
        FindingState.VALIDATED,
        FindingState.FALSE_POSITIVE,
        FindingState.SUPPRESSED,
    },
}


@dataclass
class LifecycleEvent:
    """A single lifecycle transition record."""

    result_id: str
    from_state: FindingState
    to_state: FindingState
    actor: str | None = None
    reason: str | None = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = field(default_factory=dict)


class FindingsLifecycle:
    """State machine governing the lifecycle of each finding."""

    def __init__(self) -> None:
        self._results: dict[str, UnifiedSecurityResult] = {}
        self._states: dict[str, FindingState] = {}
        self._history: list[LifecycleEvent] = []

    def register(self, result: UnifiedSecurityResult) -> FindingState:
        """Register a new finding in DISCOVERED state."""
        self._results[result.result_id] = result
        self._states[result.result_id] = FindingState.DISCOVERED
        self._history.append(
            LifecycleEvent(
                result_id=result.result_id,
                from_state=FindingState.DISCOVERED,
                to_state=FindingState.DISCOVERED,
                actor="system",
                reason="registered",
            )
        )
        return FindingState.DISCOVERED

    def get_state(self, result_id: str) -> FindingState | None:
        return self._states.get(result_id)

    def get_result(self, result_id: str) -> UnifiedSecurityResult | None:
        return self._results.get(result_id)

    def transition(
        self,
        result_id: str,
        to_state: FindingState,
        *,
        actor: str | None = None,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Transition a finding to a new state if the transition is valid."""
        current = self._states.get(result_id)
        if current is None:
            return False
        allowed = _TRANSITIONS.get(current, set())
        if to_state not in allowed:
            return False
        self._states[result_id] = to_state
        result = self._results.get(result_id)
        if result is not None:
            result.validation_status = _to_validation_status(to_state)
            result.updated_at = __import__("datetime").datetime.now(UTC)
        self._history.append(
            LifecycleEvent(
                result_id=result_id,
                from_state=current,
                to_state=to_state,
                actor=actor,
                reason=reason,
                metadata=metadata or {},
            )
        )
        return True

    def mark_validated(self, result_id: str, *,
                       actor: str | None = None,
                       reason: str | None = None) -> bool:
        return self.transition(
            result_id, FindingState.VALIDATED, actor=actor, reason=reason,
        )

    def mark_false_positive(self, result_id: str, *,
                            actor: str | None = None,
                            reason: str | None = None) -> bool:
        return self.transition(
            result_id, FindingState.FALSE_POSITIVE, actor=actor, reason=reason,
        )

    def mark_suppressed(self, result_id: str, *,
                        actor: str | None = None,
                        reason: str | None = None) -> bool:
        return self.transition(
            result_id, FindingState.SUPPRESSED, actor=actor, reason=reason,
        )

    def mark_remediated(self, result_id: str, *,
                        actor: str | None = None,
                        reason: str | None = None) -> bool:
        return self.transition(
            result_id, FindingState.REMEDIATED, actor=actor, reason=reason,
        )

    def reopen(self, result_id: str, *,
               actor: str | None = None,
               reason: str | None = None) -> bool:
        return self.transition(
            result_id, FindingState.REOPENED, actor=actor, reason=reason,
        )

    def history(self, result_id: str | None = None) -> list[LifecycleEvent]:
        if result_id is None:
            return list(self._history)
        return [e for e in self._history if e.result_id == result_id]

    def summary(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for state in self._states.values():
            key = state.value
            counts[key] = counts.get(key, 0) + 1
        return {
            "total_findings": len(self._states),
            "by_state": counts,
            "events": len(self._history),
        }


def _to_validation_status(state: FindingState) -> ValidationStatus:
    mapping = {
        FindingState.DISCOVERED: ValidationStatus.UNVALIDATED,
        FindingState.CORRELATED: ValidationStatus.UNVALIDATED,
        FindingState.VALIDATION_PENDING: ValidationStatus.VALIDATION_PENDING,
        FindingState.VALIDATED: ValidationStatus.VALIDATED,
        FindingState.FALSE_POSITIVE: ValidationStatus.FALSE_POSITIVE,
        FindingState.SUPPRESSED: ValidationStatus.UNVALIDATED,
        FindingState.REMEDIATED: ValidationStatus.VALIDATED,
        FindingState.REOPENED: ValidationStatus.UNVALIDATED,
    }
    return mapping[state]
