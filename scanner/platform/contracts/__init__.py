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
from .intelligence import (
    IntelligenceCorrelator,
    attach_platform,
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
from .plugins import load_plugin_file, load_plugin_module, load_plugins
from .reasoning import AssessmentReasoner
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
    "AssessmentReasoner",
    "FindingLifecycle",
    "InputSpec",
    "IntelligenceCorrelator",
    "KnowledgeService",
    "ModuleContract",
    "ModuleRegistry",
    "OutputSpec",
    "PlatformEvent",
    "PlatformEventBus",
    "attach_intelligence",
    "attach_platform",
    "ensure_builtins",
    "load_plugin_file",
    "load_plugin_module",
    "load_plugins",
    "plan_modules",
    "plan_stages",
]
