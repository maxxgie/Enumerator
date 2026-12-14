"""Universal integration contract framework.

Modules publish discoveries, contribute to the shared knowledge
model, react to platform events, and submit findings through one
lifecycle — coordinated by the registry, planner, intelligence
attachment, and reasoning consumers instead of direct dependencies.
"""

from .events import (
    DEFAULT_BUS,
    EVENT_KINDS,
    PlatformEvent,
    PlatformEventBus,
)
from .knowledge import KnowledgeService, attach_intelligence
from .lifecycle import FindingLifecycle
from .model import (
    CONTRACT_VERSION,
    KNOWLEDGE_KINDS,
    InputSpec,
    ModuleContract,
    OutputSpec,
)
from .planner import plan_modules, plan_stages
from .registry import (
    DEFAULT_REGISTRY,
    ModuleRegistry,
    ensure_builtins,
)

__all__ = [
    "CONTRACT_VERSION",
    "DEFAULT_BUS",
    "DEFAULT_REGISTRY",
    "EVENT_KINDS",
    "KNOWLEDGE_KINDS",
    "FindingLifecycle",
    "InputSpec",
    "KnowledgeService",
    "ModuleContract",
    "ModuleRegistry",
    "OutputSpec",
    "PlatformEvent",
    "PlatformEventBus",
    "attach_intelligence",
    "ensure_builtins",
    "plan_modules",
    "plan_stages",
]
