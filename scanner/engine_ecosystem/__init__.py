"""Engine Ecosystem package.

Pluggable security detection engine contracts and management layer for
Enumerator. Future engines (ZAP, Nuclei, Nmap, Katana, Semgrep, etc.)
integrate through the :class:`Engine` contract in ``contracts.py`` without
modifying core Enumerator logic.

Submodules:
    contracts        - Engine interface, descriptors, health, config, results
    manager          - EngineManager: registration, discovery, health, lifecycle
    orchestrator     - DetectionOrchestrator: scope-aware scheduling & execution
    result_model     - UnifiedSecurityResult: normalized engine output schema
    findings_lifecycle - FindingsLifecycle: state machine for findings
    intelligence_layer - IntelligenceLayer: knowledge graph & correlation
    validation_framework - ValidationFramework: evidence, confidence, dedup
    cli              - CLI commands for engine management
"""

from .parsers import (
    OutputFormat,
    get_parser,
    parse_output,
    parse_output_stream,
)
from .contracts import (
    Engine,
    EngineCapability,
    EngineConfig,
    EngineDescriptor,
    EngineExecutionContext,
    EngineExecutionResult,
    EngineHealth,
    EngineRegistration,
    EngineStatus,
    EngineType,
    StreamResult,
)
from .engines import SubfinderEngine, SubfinderEngineConfig, ZapEngine, ZapEngineConfig
from .installer import EngineInstaller
from .findings_lifecycle import FindingsLifecycle, FindingState, LifecycleEvent
from .intelligence_layer import (
    AttackChainStep,
    CorrelationCluster,
    IntelligenceLayer,
    IntelligenceReport,
)
from .manager import EngineManager, EngineManagerConfig, ExecutionRecord
from .discovery import EngineDiscoveryService
from .orchestrator import AssessmentResult, AssessmentScope, DetectionOrchestrator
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
from .validation_framework import ValidationDecision, ValidationFramework, ValidationRule

__all__ = [
    "AssessmentResult",
    "AssessmentScope",
    "Asset",
    "AttackChainStep",
    "ConfidenceLevel",
    "CorrelationCluster",
    "DetectionOrchestrator",
    "Endpoint",
    "Engine",
    "EngineCapability",
    "OutputFormat",
    "get_parser",
    "parse_output",
    "parse_output_stream",
    "EngineConfig",
    "EngineDescriptor",
    "EngineExecutionContext",
    "EngineExecutionResult",
    "EngineHealth",
    "EngineManager",
    "EngineManagerConfig",
    "EngineDiscoveryService",
    "EngineRegistration",
    "EngineStatus",
    "EngineType",
    "Evidence",
    "EvidenceType",
    "ExecutionRecord",
    "FindingState",
    "FindingsLifecycle",
    "IntelligenceLayer",
    "IntelligenceReport",
    "LifecycleEvent",
    "Severity",
    "SubfinderEngine",
    "SubfinderEngineConfig",
    "EngineInstaller",
    "StreamResult",
    "Technology",
    "UnifiedSecurityResult",
    "ValidationDecision",
    "ValidationFramework",
    "ValidationRule",
    "ValidationStatus",
    "ZapEngine",
    "ZapEngineConfig",
]
