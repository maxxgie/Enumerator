"""Universal module contract model (Phase 2).

Every Enumerator module — existing or future — is described by one
``ModuleContract``: identity, consumable inputs, produced outputs,
dependencies, and the events it publishes/consumes. Modules never talk
to each other directly; they contribute to the shared knowledge model
and react to platform events, and the registry/planner reason about
capabilities without knowing module internals.
"""

from __future__ import annotations

from dataclasses import dataclass

CONTRACT_VERSION = "1"

# Shared knowledge kinds (Phase 3 vocabulary). Modules produce/consume
# these; the knowledge service maps each kind onto the platform tables.
KNOWLEDGE_KINDS = (
    "asset", "host", "service", "technology", "endpoint", "api",
    "user", "role", "auth_flow", "authorization", "parameter",
    "javascript", "dns_record", "certificate", "email", "cloud_asset",
    "relationship", "observation", "vulnerability", "evidence",
    "finding", "hypothesis", "report", "task", "configuration",
    "mobile_app", "mobile_component",
)

# Module categories used for planning/health grouping.
CATEGORIES = ("collection", "analysis", "assessment", "reasoning",
              "workflow", "reporting", "platform", "security")


@dataclass(frozen=True)
class InputSpec:
    """One consumable knowledge dependency."""

    kind: str
    required: bool = True
    description: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "required": self.required,
                "description": self.description}


@dataclass(frozen=True)
class OutputSpec:
    """One producible knowledge contribution."""

    kind: str
    description: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "description": self.description}


@dataclass
class ModuleContract:
    """The universal integration contract for one module."""

    name: str
    purpose: str = ""
    version: str = CONTRACT_VERSION
    category: str = "analysis"
    capabilities: tuple[str, ...] = ()
    operations: tuple[str, ...] = ()
    inputs: tuple[InputSpec, ...] = ()
    outputs: tuple[OutputSpec, ...] = ()
    required: tuple[str, ...] = ()
    optional: tuple[str, ...] = ()
    related: tuple[str, ...] = ()
    publishes: tuple[str, ...] = ()
    consumes_events: tuple[str, ...] = ()
    execution: str = "workflow"
    source: str = "builtin"

    @property
    def input_kinds(self) -> list[str]:
        return [i.kind for i in self.inputs]

    @property
    def required_kinds(self) -> list[str]:
        return [i.kind for i in self.inputs if i.required]

    @property
    def output_kinds(self) -> list[str]:
        return [o.kind for o in self.outputs]

    def consumes(self, kind: str) -> bool:
        return kind in self.input_kinds

    def produces(self, kind: str) -> bool:
        return kind in self.output_kinds

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "purpose": self.purpose,
            "version": self.version,
            "category": self.category,
            "capabilities": list(self.capabilities),
            "operations": list(self.operations),
            "inputs": [i.to_dict() for i in self.inputs],
            "outputs": [o.to_dict() for o in self.outputs],
            "required": list(self.required),
            "optional": list(self.optional),
            "related": list(self.related),
            "publishes": list(self.publishes),
            "consumes_events": list(self.consumes_events),
            "execution": self.execution,
            "source": self.source,
        }
