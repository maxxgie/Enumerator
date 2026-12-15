"""AEK handler registry: kind -> async handler with scheduling metadata."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any


@dataclass
class NodeContext:
    """Everything a handler needs; superset of workflow.WorkflowContext."""

    db: Any
    program_id: int
    root: str
    cfg_dict: dict = field(default_factory=dict)
    scope: object | None = None
    audit: object | None = None
    metrics: object | None = None
    fpdb: object | None = None
    output_dir: str | None = None
    input_ref: dict = field(default_factory=dict)
    execution_id: int | None = None
    node_key: str = ""
    kind: str = ""
    attempt: int = 1
    force: bool = False
    checks: list[str] = field(default_factory=list)

    def workflow_context(self):
        """Build the legacy WorkflowContext for ModuleSpec runners."""
        from ...workflow.engine import WorkflowContext

        return WorkflowContext(
            db=self.db, program_id=self.program_id, root=self.root,
            cfg_dict=self.cfg_dict, scope=self.scope, audit=self.audit,
            metrics=self.metrics, fpdb=self.fpdb, output_dir=self.output_dir,
            force=self.force, checks=list(self.checks))


Handler = Callable[[NodeContext], Awaitable[dict]]


@dataclass
class RegisteredHandler:
    kind: str
    handler: Handler
    requires_authorized: bool = False
    concurrency_class: str = "network"
    timeout_s: int = 600
    max_attempts: int = 3


class HandlerRegistry:
    def __init__(self) -> None:
        self._handlers: dict[str, RegisteredHandler] = {}
        self.warnings: list[str] = []

    def register(self, kind: str, handler: Handler, *,
                 requires_authorized: bool = False,
                 concurrency_class: str = "network",
                 timeout_s: int = 600, max_attempts: int = 3,
                 replace: bool = False) -> RegisteredHandler:
        if kind in self._handlers and not replace:
            raise ValueError(f"handler already registered for kind {kind!r}")
        entry = RegisteredHandler(
            kind=kind, handler=handler,
            requires_authorized=bool(requires_authorized),
            concurrency_class=concurrency_class or "network",
            timeout_s=max(1, int(timeout_s)),
            max_attempts=max(1, int(max_attempts)))
        self._handlers[kind] = entry
        return entry

    def get(self, kind: str) -> RegisteredHandler:
        try:
            return self._handlers[kind]
        except KeyError:
            raise KeyError(
                f"no handler registered for kind {kind!r} "
                f"(registered: {', '.join(sorted(self._handlers)) or 'none'})"
            ) from None

    def has(self, kind: str) -> bool:
        return kind in self._handlers

    def kinds(self) -> list[str]:
        return sorted(self._handlers)

    def __contains__(self, kind: str) -> bool:
        return kind in self._handlers

    def __len__(self) -> int:
        return len(self._handlers)
