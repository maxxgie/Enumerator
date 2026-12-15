"""Module capability derivation (Phase 1 + Phase 12).

The capability map is *derived* from the platform's existing sources of
truth instead of hand-maintained per module:

- GUI workspace modules (``scanner.gui.workspace.MODULES``): identity,
  purpose, GUI group, and the workflow/kind it starts.
- Workflow stages (coroutine functions in ``scanner.workflow.workflows``).
- Registered security checks (``db.list_security_checks()`` when a
  database is supplied).

Well-known modules carry curated input/output/event contracts; every
other module gets a deterministic contract from keyword classification
of its id/label/description/group. Adding a workspace module or a
workflow stage therefore registers it with the platform automatically.
Future/plugin modules register explicitly via ``ModuleRegistry``.
"""

from __future__ import annotations

import inspect

from .events import (
    ANALYSIS_REQUIRED,
    API_DISCOVERED,
    ASSET_DISCOVERED,
    AUTH_FLOW_DISCOVERED,
    CERTIFICATE_DISCOVERED,
    DISCOVERY_COMPLETED,
    ENDPOINT_DISCOVERED,
    EVIDENCE_COLLECTED,
    FINDING_CANDIDATE_CREATED,
    FINDING_OBSERVATION_RECORDED,
    HOST_DISCOVERED,
    HYPOTHESIS_GENERATED,
    SERVICE_IDENTIFIED,
    SUSPICIOUS_BEHAVIOR,
    TASK_COMPLETED,
    TECHNOLOGY_DETECTED,
    VALIDATION_REQUESTED,
)
from .model import InputSpec, ModuleContract, OutputSpec

I = InputSpec
O = OutputSpec

_DISCOVERY_EVENTS = {
    "asset": ASSET_DISCOVERED,
    "host": HOST_DISCOVERED,
    "service": SERVICE_IDENTIFIED,
    "technology": TECHNOLOGY_DETECTED,
    "endpoint": ENDPOINT_DISCOVERED,
    "api": API_DISCOVERED,
    "certificate": CERTIFICATE_DISCOVERED,
    "auth_flow": AUTH_FLOW_DISCOVERED,
}

_KEYWORD_KINDS = (
    ("api", "api"), ("endpoint", "endpoint"), ("javascript", "javascript"),
    ("js ", "javascript"), ("parameter", "parameter"),
    ("technolog", "technology"), ("port", "service"),
    ("network", "service"), ("host", "host"), ("domain", "asset"),
    ("subdomain", "asset"), ("asset", "asset"), ("dns", "dns_record"),
    ("cert", "certificate"), ("email", "email"), ("cloud", "cloud_asset"),
    ("auth", "auth_flow"), ("role", "role"), ("user", "user"),
    ("finding", "finding"), ("evidence", "evidence"),
    ("vulnerab", "vulnerability"), ("report", "report"),
)


def _kinds_from_text(*texts: str) -> list[str]:
    joined = " ".join(texts).lower()
    kinds: list[str] = []
    for needle, kind in _KEYWORD_KINDS:
        if needle in joined and kind not in kinds:
            kinds.append(kind)
    return kinds


def _category(group: str, start: dict | None) -> str:
    g = (group or "").lower()
    kind = (start or {}).get("kind", "")
    if kind == "report" or "report" in g:
        return "reporting"
    if kind == "workflow" and "automation" in g:
        return "workflow"
    if any(w in g for w in ("check", "exploitation", "access", "takeover",
                             "security", "infrastructure &", "auth")):
        return "security"
    if any(w in g for w in ("system", "operations", "management",
                             "overview", "engagement")):
        return "platform"
    if any(w in g for w in ("collection", "infrastructure")):
        return "collection"
    return "analysis"


def _events_for(outputs: list[str], category: str) -> list[str]:
    events = [_DISCOVERY_EVENTS[k] for k in outputs
              if k in _DISCOVERY_EVENTS]
    if category == "collection":
        events.append(DISCOVERY_COMPLETED)
    if category == "analysis":
        events += [HYPOTHESIS_GENERATED, ANALYSIS_REQUIRED]
    if category == "security":
        events += [FINDING_OBSERVATION_RECORDED,
                   FINDING_CANDIDATE_CREATED, EVIDENCE_COLLECTED]
    if category == "workflow":
        events += [TASK_COMPLETED, VALIDATION_REQUESTED]
    return list(dict.fromkeys(events))


# Curated contracts for the platform's load-bearing modules. Inputs are
# (kind, required); the module still runs without optional inputs.
CURATED: dict[str, dict] = {
    "recon": {
        "category": "collection",
        "inputs": [("asset", True), ("configuration", False)],
        "outputs": ["asset", "host", "dns_record", "service",
                    "technology", "certificate"],
        "related": ["network", "crawler", "intelligence"],
    },
    "network": {
        "category": "collection",
        "inputs": [("asset", True), ("host", False),
                   ("configuration", False)],
        "outputs": ["host", "service", "technology", "certificate",
                    "observation", "evidence", "relationship"],
        "related": ["recon", "intelligence", "security"],
    },
    "crawler": {
        "category": "collection",
        "inputs": [("asset", True), ("host", False)],
        "outputs": ["endpoint", "parameter", "javascript", "api",
                    "technology", "evidence"],
        "related": ["api", "javascript", "parameters"],
    },
    "technologies": {
        "category": "collection",
        "inputs": [("asset", True), ("host", False),
                   ("endpoint", False)],
        "outputs": ["technology", "relationship"],
        "related": ["recon", "crawler", "attack-surface"],
    },
    "api": {
        "category": "collection",
        "inputs": [("asset", True), ("endpoint", False)],
        "outputs": ["api", "endpoint"],
        "related": ["crawler", "graphql"],
    },
    "attack-surface": {
        "category": "analysis",
        "inputs": [("asset", True), ("host", False), ("service", False),
                   ("technology", False), ("endpoint", False),
                   ("relationship", False)],
        "outputs": ["relationship", "hypothesis", "finding"],
        "related": ["intelligence", "recon", "network"],
    },
    "security": {
        "category": "security",
        "inputs": [("asset", True), ("endpoint", False),
                   ("technology", False), ("service", False),
                   ("configuration", False)],
        "outputs": ["finding", "vulnerability", "evidence",
                    "observation"],
        "related": ["validate", "active-confirm", "research"],
    },
    "validate": {
        "category": "assessment",
        "inputs": [("vulnerability", True), ("evidence", False),
                   ("endpoint", False)],
        "outputs": ["finding", "evidence"],
        "related": ["security", "active-confirm"],
    },
    "active-confirm": {
        "category": "assessment",
        "inputs": [("finding", True), ("evidence", False)],
        "outputs": ["finding", "evidence"],
        "related": ["validate"],
    },
    "reporting": {
        "category": "reporting",
        "inputs": [("asset", False), ("finding", False),
                   ("evidence", False), ("technology", False),
                   ("service", False)],
        "outputs": ["report"],
        "related": ["attack-surface"],
    },
    "pipeline": {
        "category": "workflow",
        "inputs": [("asset", True)],
        "outputs": ["asset", "endpoint", "relationship", "finding",
                    "report"],
        "related": ["recon", "crawler", "intelligence", "security"],
    },
    "dns": {
        "category": "collection",
        "inputs": [("asset", True)],
        "outputs": ["dns_record", "host", "certificate"],
        "related": ["recon"],
    },
    "email": {
        "category": "collection",
        "inputs": [("asset", True)],
        "outputs": ["email", "dns_record", "host"],
        "related": ["recon", "dns"],
    },
    "cloud": {
        "category": "collection",
        "inputs": [("asset", False), ("host", False)],
        "outputs": ["cloud_asset", "host", "relationship"],
        "related": ["network", "recon"],
    },
    "mobile": {
        "category": "collection",
        "inputs": [("asset", False), ("configuration", False)],
        "outputs": ["mobile_app", "mobile_component", "technology",
                    "endpoint", "api", "certificate", "asset",
                    "relationship", "observation", "evidence"],
        "related": ["recon", "api", "security", "attack-surface"],
    },
}


def _contract(name: str, purpose: str, category: str,
              inputs: list[tuple[str, bool]], outputs: list[str],
              capabilities: tuple[str, ...] = (),
              operations: tuple[str, ...] = (),
              execution: str = "workflow",
              related: tuple[str, ...] = (),
              source: str = "builtin") -> ModuleContract:
    events = _events_for(outputs, category)
    if category == "security":
        events.append(SUSPICIOUS_BEHAVIOR)
    return ModuleContract(
        name=name, purpose=purpose, category=category,
        capabilities=capabilities or (name,),
        operations=operations or (execution,),
        inputs=tuple(InputSpec(k, required=r) for k, r in inputs),
        outputs=tuple(OutputSpec(k) for k in dict.fromkeys(outputs)),
        required=tuple(k for k, r in inputs if r),
        optional=tuple(k for k, r in inputs if not r),
        related=related,
        publishes=tuple(events),
        execution=execution,
        source=source,
    )


def workspace_module_contracts() -> list[ModuleContract]:
    from ...gui.workspace import MODULES

    contracts: list[ModuleContract] = []
    for module in MODULES:
        name = module["id"]
        start = module.get("start") or {}
        category = _category(module.get("group", ""), start)
        execution = str(start.get("kind") or "view")
        curated = CURATED.get(name)
        if curated:
            contracts.append(_contract(
                name, module.get("description", ""),
                curated["category"], curated["inputs"],
                curated["outputs"],
                related=tuple(curated.get("related", ())),
                execution=execution))
            continue
        outputs = _kinds_from_text(name, module.get("label", ""),
                                   module.get("description", ""))
        if category == "security":
            outputs = list(dict.fromkeys(
                [*outputs, "finding", "evidence", "observation"]))
        elif category in ("analysis", "assessment"):
            outputs = list(dict.fromkeys([*outputs, "hypothesis"]))
        elif not outputs:
            outputs = ["observation"]
        inputs = [("asset", module.get("group") != "Overview")]
        for kind in _kinds_from_text(module.get("description", "")):
            if kind not in outputs and kind != "asset":
                inputs.append((kind, False))
        contracts.append(_contract(
            name, module.get("description", ""), category,
            inputs, outputs, execution=execution))
    return contracts


_STAGE_ALIASES = {
    "js_analyze": "javascript",
    "api_discover": "api",
    "auth_analyze": "auth",
    "http_analyze": "technologies",
    "access_map": "authz",
    "role_matrix": "authz",
    "browser_crawl": "crawler",
    "planner_execute": "pipeline",
    "passive": "recon",
    "cloud_storage": "cloud",
    "archival": "historical",
    "api_drift": "api",
}


def workflow_stage_contracts() -> list[ModuleContract]:
    from ...workflow import workflows as workflow_module

    contracts: list[ModuleContract] = []
    for name, _fn in inspect.getmembers(workflow_module,
                                        predicate=inspect.iscoroutinefunction):
        if name.startswith("_"):
            continue
        alias = _STAGE_ALIASES.get(name, name.replace("_", "-"))
        curated = CURATED.get(name) or CURATED.get(alias)
        if curated:
            inputs = [(k, r) for k, r in curated["inputs"]]
            outputs = list(curated["outputs"])
            category = curated["category"]
        else:
            outputs = _kinds_from_text(name) or ["observation"]
            inputs = [("asset", True)]
            category = "workflow"
        contracts.append(_contract(
            f"workflow:{name}", f"Workflow stage {name}.", category,
            inputs, outputs, execution="workflow",
            related=tuple(curated.get("related", ()))
            if curated else ()))
    return contracts


def security_check_contracts(db) -> list[ModuleContract]:
    try:
        rows = db.list_security_checks()
    except Exception:
        return []
    contracts = []
    for row in rows:
        name = str(row.get("name") or "")
        if not name:
            continue
        contracts.append(_contract(
            f"security:{name}",
            str(row.get("description") or f"Security check {name}."),
            "security",
            [("endpoint", False), ("asset", False),
             ("technology", False), ("service", False)],
            ["finding", "evidence", "observation"],
            operations=("scan",), execution="security"))
    return contracts


def build_builtin_contracts(db=None) -> list[ModuleContract]:
    contracts = workspace_module_contracts() + workflow_stage_contracts()
    if db is not None:
        contracts += security_check_contracts(db)
    seen: set[str] = set()
    unique: list[ModuleContract] = []
    for contract in contracts:
        if contract.name not in seen:
            seen.add(contract.name)
            unique.append(contract)
    return unique
