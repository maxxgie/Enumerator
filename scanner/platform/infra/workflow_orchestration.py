"""Workflow Automation and Orchestration Intelligence Layer.

Coordinates engines, workers, validation, intelligence processing, and
findings generation through intelligent, adaptive workflow orchestration.
"""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.workflow_orchestration")


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class WorkflowStatus(str, Enum):
    CREATED = "created"
    PLANNING = "planning"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    RECOVERING = "recovering"


class TaskStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"
    RETRYING = "retrying"


class TaskType(str, Enum):
    DISCOVERY = "discovery"
    DNS = "dns"
    HTTP = "http"
    TECHNOLOGY = "technology"
    ENDPOINT = "endpoint"
    PORT_SCAN = "port_scan"
    VULNERABILITY = "vulnerability"
    VALIDATION = "validation"
    INTELLIGENCE = "intelligence"
    FINDING = "finding"
    REPORTING = "reporting"
    CUSTOM = "custom"


class WorkflowProfile(str, Enum):
    FAST = "fast"
    DEEP = "deep"
    STEALTH = "stealth"
    CONTINUOUS = "continuous"
    CUSTOM = "custom"


class ConditionOperator(str, Enum):
    EQUALS = "equals"
    NOT_EQUALS = "not_equals"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    GREATER_THAN = "greater_than"
    LESS_THAN = "less_than"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"


class FailureStrategy(str, Enum):
    RETRY = "retry"
    SKIP = "skip"
    ABORT = "abort"
    FALLBACK = "fallback"
    CONTINUE = "continue"


# ---------------------------------------------------------------------------
# Workflow condition
# ---------------------------------------------------------------------------

@dataclass
class WorkflowCondition:
    """A condition for conditional execution."""

    condition_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    field: str = ""
    operator: ConditionOperator = ConditionOperator.EQUALS
    value: Any = None
    description: str = ""

    def evaluate(self, context: Dict[str, Any]) -> bool:
        """Evaluate the condition against a context."""
        actual = self._get_field(context, self.field)
        if self.operator == ConditionOperator.EQUALS:
            return actual == self.value
        elif self.operator == ConditionOperator.NOT_EQUALS:
            return actual != self.value
        elif self.operator == ConditionOperator.CONTAINS:
            if isinstance(actual, (list, str, dict, set)):
                return self.value in actual
            return False
        elif self.operator == ConditionOperator.NOT_CONTAINS:
            if isinstance(actual, (list, str, dict, set)):
                return self.value not in actual
            return True
        elif self.operator == ConditionOperator.GREATER_THAN:
            try:
                return float(actual) > float(self.value)
            except (ValueError, TypeError):
                return False
        elif self.operator == ConditionOperator.LESS_THAN:
            try:
                return float(actual) < float(self.value)
            except (ValueError, TypeError):
                return False
        elif self.operator == ConditionOperator.EXISTS:
            return actual is not None
        elif self.operator == ConditionOperator.NOT_EXISTS:
            return actual is None
        return False

    def _get_field(self, context: Dict[str, Any], field_path: str) -> Any:
        parts = field_path.split(".")
        current = context
        for part in parts:
            if isinstance(current, dict):
                current = current.get(part)
            elif hasattr(current, part):
                current = getattr(current, part)
            else:
                return None
        return current

    def to_dict(self) -> dict:
        return {
            "condition_id": self.condition_id,
            "field": self.field,
            "operator": self.operator.value,
            "value": self.value,
            "description": self.description,
        }


# ---------------------------------------------------------------------------
# Workflow task
# ---------------------------------------------------------------------------

@dataclass
class WorkflowTask:
    """A task within a workflow."""

    task_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    task_type: TaskType = TaskType.CUSTOM
    engine_id: str = ""
    action: str = ""
    parameters: Dict[str, Any] = field(default_factory=dict)
    dependencies: List[str] = field(default_factory=list)  # task IDs
    conditions: List[WorkflowCondition] = field(default_factory=list)
    status: TaskStatus = TaskStatus.PENDING
    priority: int = 5
    retry_count: int = 0
    max_retries: int = 3
    timeout: float = 300.0
    failure_strategy: FailureStrategy = FailureStrategy.RETRY
    fallback_task: Optional[str] = None
    result: Optional[Any] = None
    error: str = ""
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "name": self.name,
            "task_type": self.task_type.value,
            "engine_id": self.engine_id,
            "action": self.action,
            "parameters": dict(self.parameters),
            "dependencies": list(self.dependencies),
            "conditions": [c.to_dict() for c in self.conditions],
            "status": self.status.value,
            "priority": self.priority,
            "retry_count": self.retry_count,
            "max_retries": self.max_retries,
            "timeout": self.timeout,
            "failure_strategy": self.failure_strategy.value,
            "fallback_task": self.fallback_task,
            "error": self.error,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "metadata": dict(self.metadata),
        }

    def can_run(self, completed_tasks: Set[str], context: Dict[str, Any]) -> bool:
        """Check if this task can run (deps met + conditions satisfied)."""
        # dependencies
        for dep in self.dependencies:
            if dep not in completed_tasks:
                return False
        # conditions
        for cond in self.conditions:
            if not cond.evaluate(context):
                return False
        return True

    def duration(self) -> Optional[float]:
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        return None


# ---------------------------------------------------------------------------
# Workflow stage
# ---------------------------------------------------------------------------

@dataclass
class WorkflowStage:
    """A stage in a workflow (group of tasks)."""

    stage_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    tasks: List[WorkflowTask] = field(default_factory=list)
    parallel: bool = True
    conditions: List[WorkflowCondition] = field(default_factory=list)
    order: int = 0

    def to_dict(self) -> dict:
        return {
            "stage_id": self.stage_id,
            "name": self.name,
            "description": self.description,
            "tasks": [t.to_dict() for t in self.tasks],
            "parallel": self.parallel,
            "conditions": [c.to_dict() for c in self.conditions],
            "order": self.order,
        }


# ---------------------------------------------------------------------------
# Workflow definition
# ---------------------------------------------------------------------------

@dataclass
class WorkflowDefinition:
    """A workflow definition/template."""

    workflow_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = ""
    description: str = ""
    profile: WorkflowProfile = WorkflowProfile.CUSTOM
    stages: List[WorkflowStage] = field(default_factory=list)
    global_conditions: List[WorkflowCondition] = field(default_factory=list)
    max_concurrent_tasks: int = 4
    timeout: float = 3600.0
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "workflow_id": self.workflow_id,
            "name": self.name,
            "description": self.description,
            "profile": self.profile.value,
            "stages": [s.to_dict() for s in self.stages],
            "global_conditions": [c.to_dict() for c in self.global_conditions],
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "timeout": self.timeout,
            "metadata": dict(self.metadata),
        }

    def get_all_tasks(self) -> List[WorkflowTask]:
        tasks = []
        for stage in self.stages:
            tasks.extend(stage.tasks)
        return tasks


# ---------------------------------------------------------------------------
# Workflow execution
# ---------------------------------------------------------------------------

@dataclass
class WorkflowExecution:
    """A running instance of a workflow."""

    execution_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    workflow_id: str = ""
    workflow_name: str = ""
    target: str = ""
    status: WorkflowStatus = WorkflowStatus.CREATED
    profile: WorkflowProfile = WorkflowProfile.CUSTOM
    context: Dict[str, Any] = field(default_factory=dict)
    tasks: Dict[str, WorkflowTask] = field(default_factory=dict)
    stages: List[WorkflowStage] = field(default_factory=list)
    completed_tasks: Set[str] = field(default_factory=set)
    failed_tasks: Set[str] = field(default_factory=set)
    skipped_tasks: Set[str] = field(default_factory=set)
    current_stage: str = ""
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    error: str = ""
    history: List[Dict[str, Any]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "execution_id": self.execution_id,
            "workflow_id": self.workflow_id,
            "workflow_name": self.workflow_name,
            "target": self.target,
            "status": self.status.value,
            "profile": self.profile.value,
            "context": dict(self.context),
            "tasks": {k: v.to_dict() for k, v in self.tasks.items()},
            "current_stage": self.current_stage,
            "completed_count": len(self.completed_tasks),
            "failed_count": len(self.failed_tasks),
            "skipped_count": len(self.skipped_tasks),
            "total_tasks": len(self.tasks),
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "history": list(self.history),
            "metadata": dict(self.metadata),
        }

    def progress(self) -> float:
        total = len(self.tasks)
        if total == 0:
            return 0.0
        done = len(self.completed_tasks) + len(self.failed_tasks) + len(self.skipped_tasks)
        return round(done / total * 100, 1)

    def add_history(self, action: str, details: Optional[Dict[str, Any]] = None) -> None:
        self.history.append({
            "timestamp": time.monotonic(),
            "action": action,
            "details": details or {},
        })


# ---------------------------------------------------------------------------
# Workflow planner (dynamic execution plan)
# ---------------------------------------------------------------------------

class WorkflowPlanner:
    """Creates dynamic execution plans based on target type and context."""

    def __init__(self):
        self._templates: Dict[str, WorkflowDefinition] = {}
        self._lock = threading.RLock()
        self._register_default_templates()

    def _register_default_templates(self) -> None:
        # Recon workflow
        recon = WorkflowDefinition(
            name="Reconnaissance",
            description="Discover attack surface",
            profile=WorkflowProfile.FAST,
        )
        recon.stages = [
            WorkflowStage(name="Discovery", order=1, tasks=[
                WorkflowTask(name="DNS Discovery", task_type=TaskType.DNS, action="dns_discover",
                            parameters={"target": "{target}"}, priority=1),
                WorkflowTask(name="Subdomain Enum", task_type=TaskType.DISCOVERY, action="subdomain_enum",
                            parameters={"target": "{target}"}, priority=1),
            ]),
            WorkflowStage(name="HTTP Discovery", order=2, tasks=[
                WorkflowTask(name="HTTP Probe", task_type=TaskType.HTTP, action="http_probe",
                            parameters={"target": "{target}"}, dependencies=["DNS Discovery", "Subdomain Enum"],
                            priority=2),
                WorkflowTask(name="Technology Detection", task_type=TaskType.TECHNOLOGY, action="tech_detect",
                            parameters={"target": "{target}"}, dependencies=["HTTP Probe"], priority=2),
            ]),
            WorkflowStage(name="Endpoint Discovery", order=3, tasks=[
                WorkflowTask(name="Endpoint Crawl", task_type=TaskType.ENDPOINT, action="endpoint_crawl",
                            parameters={"target": "{target}"}, dependencies=["HTTP Probe"], priority=3),
            ]),
        ]
        self._templates["recon"] = recon

        # Web assessment workflow
        web = WorkflowDefinition(
            name="Web Assessment",
            description="Full web application assessment",
            profile=WorkflowProfile.DEEP,
        )
        web.stages = [
            WorkflowStage(name="Discovery", order=1, tasks=[
                WorkflowTask(name="DNS Discovery", task_type=TaskType.DNS, action="dns_discover",
                            parameters={"target": "{target}"}, priority=1),
                WorkflowTask(name="HTTP Probe", task_type=TaskType.HTTP, action="http_probe",
                            parameters={"target": "{target}"}, priority=1),
            ]),
            WorkflowStage(name="Technology", order=2, tasks=[
                WorkflowTask(name="Technology Detection", task_type=TaskType.TECHNOLOGY, action="tech_detect",
                            parameters={"target": "{target}"}, dependencies=["HTTP Probe"], priority=2),
            ]),
            WorkflowStage(name="Endpoints", order=3, tasks=[
                WorkflowTask(name="Endpoint Discovery", task_type=TaskType.ENDPOINT, action="endpoint_discover",
                            parameters={"target": "{target}"}, dependencies=["HTTP Probe"], priority=2),
            ]),
            WorkflowStage(name="Vulnerability", order=4, tasks=[
                WorkflowTask(name="Vuln Scan", task_type=TaskType.VULNERABILITY, action="vuln_scan",
                            parameters={"target": "{target}"}, dependencies=["Technology Detection", "Endpoint Discovery"],
                            priority=3),
            ]),
            WorkflowStage(name="Validation", order=5, tasks=[
                WorkflowTask(name="Validate Findings", task_type=TaskType.VALIDATION, action="validate_findings",
                            parameters={"target": "{target}"}, dependencies=["Vuln Scan"], priority=4),
            ]),
            WorkflowStage(name="Reporting", order=6, tasks=[
                WorkflowTask(name="Generate Report", task_type=TaskType.REPORTING, action="generate_report",
                            parameters={"target": "{target}"}, dependencies=["Validate Findings"], priority=5),
            ]),
        ]
        self._templates["web_assessment"] = web

        # Infrastructure workflow
        infra = WorkflowDefinition(
            name="Infrastructure Assessment",
            description="Network and infrastructure assessment",
            profile=WorkflowProfile.DEEP,
        )
        infra.stages = [
            WorkflowStage(name="Discovery", order=1, tasks=[
                WorkflowTask(name="Host Discovery", task_type=TaskType.DISCOVERY, action="host_discover",
                            parameters={"target": "{target}"}, priority=1),
            ]),
            WorkflowStage(name="Port Scan", order=2, tasks=[
                WorkflowTask(name="Port Scan", task_type=TaskType.PORT_SCAN, action="port_scan",
                            parameters={"target": "{target}"}, dependencies=["Host Discovery"], priority=2),
            ]),
            WorkflowStage(name="Service Detection", order=3, tasks=[
                WorkflowTask(name="Service Detection", task_type=TaskType.DISCOVERY, action="service_detect",
                            parameters={"target": "{target}"}, dependencies=["Port Scan"], priority=2),
            ]),
            WorkflowStage(name="Risk Analysis", order=4, tasks=[
                WorkflowTask(name="Risk Analysis", task_type=TaskType.INTELLIGENCE, action="risk_analysis",
                            parameters={"target": "{target}"}, dependencies=["Service Detection"], priority=3),
            ]),
        ]
        self._templates["infrastructure"] = infra

        # Fast profile
        fast = WorkflowDefinition(
            name="Fast Assessment",
            description="Quick scan with minimal depth",
            profile=WorkflowProfile.FAST,
        )
        fast.stages = [
            WorkflowStage(name="Quick Discovery", order=1, parallel=True, tasks=[
                WorkflowTask(name="DNS Discovery", task_type=TaskType.DNS, action="dns_discover",
                            parameters={"target": "{target}"}, priority=1),
                WorkflowTask(name="HTTP Probe", task_type=TaskType.HTTP, action="http_probe",
                            parameters={"target": "{target}"}, priority=1),
            ]),
            WorkflowStage(name="Quick Vuln", order=2, tasks=[
                WorkflowTask(name="Quick Vuln Scan", task_type=TaskType.VULNERABILITY, action="quick_vuln_scan",
                            parameters={"target": "{target}"}, dependencies=["DNS Discovery", "HTTP Probe"],
                            priority=2),
            ]),
        ]
        self._templates["fast"] = fast

    def register_template(self, template: WorkflowDefinition) -> None:
        with self._lock:
            self._templates[template.workflow_id] = template
            if not template.workflow_id:
                template.workflow_id = str(uuid.uuid4())

    def get_template(self, name_or_id: str) -> Optional[WorkflowDefinition]:
        with self._lock:
            # try by id
            if name_or_id in self._templates:
                return self._templates[name_or_id]
            # try by name
            for t in self._templates.values():
                if t.name.lower() == name_or_id.lower():
                    return t
            return None

    def list_templates(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{"workflow_id": t.workflow_id, "name": t.name,
                     "description": t.description, "profile": t.profile.value,
                     "stage_count": len(t.stages)} for t in self._templates.values()]

    def plan(self, objective: str, target: str, profile: WorkflowProfile = WorkflowProfile.CUSTOM,
             template_name: Optional[str] = None, context: Optional[Dict[str, Any]] = None) -> WorkflowDefinition:
        """Create an execution plan based on objective and target type."""
        context = context or {}

        # determine template
        if template_name:
            template = self.get_template(template_name)
            if template:
                return self._clone_template(template, target)

        # auto-select based on objective/target
        objective_lower = objective.lower()
        target_lower = target.lower()

        if "web" in objective_lower or "website" in target_lower or "http" in target_lower:
            template = self.get_template("web_assessment")
        elif "infra" in objective_lower or "network" in objective_lower:
            template = self.get_template("infrastructure")
        elif profile == WorkflowProfile.FAST:
            template = self.get_template("fast")
        else:
            template = self.get_template("recon")

        if template is None:
            template = self.get_template("recon")

        return self._clone_template(template, target)

    def _clone_template(self, template: WorkflowDefinition, target: str) -> WorkflowDefinition:
        """Clone a template and substitute target."""
        import copy
        clone = copy.deepcopy(template)
        clone.workflow_id = str(uuid.uuid4())
        # substitute {target} in parameters
        for stage in clone.stages:
            for task in stage.tasks:
                for key, val in list(task.parameters.items()):
                    if isinstance(val, str):
                        task.parameters[key] = val.replace("{target}", target)
        clone.metadata["target"] = target
        return clone

    def adapt_plan(self, execution: "WorkflowExecution", new_context: Dict[str, Any]) -> List[str]:
        """Adapt a running workflow based on new intelligence. Returns list of added task IDs."""
        added = []
        # Example: if WordPress detected, add WP-specific tasks
        techs = new_context.get("technologies", [])
        if "wordpress" in [t.lower() for t in techs]:
            # check if WP task already exists
            existing_names = {t.name for t in execution.tasks.values()}
            if "WordPress Analysis" not in existing_names:
                task = WorkflowTask(
                    name="WordPress Analysis",
                    task_type=TaskType.VULNERABILITY,
                    action="wordpress_scan",
                    parameters={"target": execution.target},
                    dependencies=[],
                    priority=3,
                )
                execution.tasks[task.task_id] = task
                added.append(task.task_id)
                execution.add_history("adaptive_task_added", {"task": task.name, "reason": "WordPress detected"})
        # if Cloudflare detected, adjust
        if "cloudflare" in [t.lower() for t in techs]:
            execution.add_history("adaptation", {"note": "Cloudflare detected, adjusting scan method"})
        return added


# ---------------------------------------------------------------------------
# Workflow engine (orchestrator)
# ---------------------------------------------------------------------------

class WorkflowEngine:
    """Central workflow orchestration engine."""

    def __init__(self, planner: Optional[WorkflowPlanner] = None,
                 task_executor: Optional[Callable] = None):
        self.planner = planner or WorkflowPlanner()
        self.task_executor = task_executor  # callable(task, context) -> result
        self._executions: Dict[str, WorkflowExecution] = {}
        self._lock = threading.RLock()
        self._listeners: List[Callable[[str, str, Any], None]] = []  # (event_type, execution_id, data)
        self._history: List[Dict[str, Any]] = []
        self._max_history = 1000

    # -- execution management --

    def create_execution(self, workflow_def: WorkflowDefinition, target: str,
                         context: Optional[Dict[str, Any]] = None) -> str:
        """Create a workflow execution from a definition. Returns execution_id."""
        exec_ = WorkflowExecution(
            workflow_id=workflow_def.workflow_id,
            workflow_name=workflow_def.name,
            target=target,
            profile=workflow_def.profile,
            context=context or {},
            stages=workflow_def.stages,
        )
        # flatten tasks
        for stage in workflow_def.stages:
            for task in stage.tasks:
                exec_.tasks[task.task_id] = task
        with self._lock:
            self._executions[exec_.execution_id] = exec_
        self._emit("workflow_created", exec_.execution_id, {"name": workflow_def.name, "target": target})
        logger.info("workflow execution created: %s (%s) for %s", exec_.execution_id, workflow_def.name, target)
        return exec_.execution_id

    def start(self, execution_id: str) -> bool:
        """Start a workflow execution."""
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None:
            return False
        if exec_.status not in (WorkflowStatus.CREATED, WorkflowStatus.PAUSED, WorkflowStatus.RECOVERING):
            return False
        exec_.status = WorkflowStatus.RUNNING
        exec_.started_at = exec_.started_at or time.monotonic()
        exec_.add_history("started", {"target": exec_.target})
        self._emit("workflow_started", execution_id, {"target": exec_.target})
        logger.info("workflow started: %s", execution_id)
        return True

    def pause(self, execution_id: str) -> bool:
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None or exec_.status != WorkflowStatus.RUNNING:
            return False
        exec_.status = WorkflowStatus.PAUSED
        exec_.add_history("paused")
        self._emit("workflow_paused", execution_id, {})
        return True

    def resume(self, execution_id: str) -> bool:
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None or exec_.status != WorkflowStatus.PAUSED:
            return False
        exec_.status = WorkflowStatus.RUNNING
        exec_.add_history("resumed")
        self._emit("workflow_resumed", execution_id, {})
        return True

    def cancel(self, execution_id: str) -> bool:
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None:
            return False
        if exec_.status in (WorkflowStatus.COMPLETED, WorkflowStatus.CANCELLED):
            return False
        exec_.status = WorkflowStatus.CANCELLED
        exec_.completed_at = time.monotonic()
        exec_.add_history("cancelled")
        self._emit("workflow_cancelled", execution_id, {})
        return True

    # -- task execution --

    def get_runnable_tasks(self, execution_id: str) -> List[WorkflowTask]:
        """Get tasks that can run now (deps met, conditions met, not yet run)."""
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None or exec_.status != WorkflowStatus.RUNNING:
            return []
        runnable = []
        for task in exec_.tasks.values():
            if task.status not in (TaskStatus.PENDING, TaskStatus.RETRYING):
                continue
            if task.can_run(exec_.completed_tasks, exec_.context):
                runnable.append(task)
        # sort by priority
        runnable.sort(key=lambda t: t.priority)
        return runnable

    def execute_task(self, execution_id: str, task_id: str) -> bool:
        """Execute a single task. Returns True on success."""
        with self._lock:
            exec_ = self._executions.get(execution_id)
            task = exec_.tasks.get(task_id) if exec_ else None
        if exec_ is None or task is None:
            return False

        task.status = TaskStatus.RUNNING
        task.started_at = time.monotonic()
        self._emit("task_started", execution_id, {"task_id": task_id, "name": task.name})

        try:
            # execute via executor or simulate
            if self.task_executor:
                result = self.task_executor(task, exec_.context)
            else:
                # default: simulate success
                time.sleep(0.01)
                result = {"status": "ok", "task": task.name}

            task.result = result
            task.status = TaskStatus.COMPLETED
            task.completed_at = time.monotonic()
            exec_.completed_tasks.add(task_id)
            exec_.add_history("task_completed", {"task_id": task_id, "name": task.name})
            self._emit("task_completed", execution_id, {"task_id": task_id, "name": task.name, "result": result})

            # update context with results
            if isinstance(result, dict):
                exec_.context[f"task_{task.name}"] = result
                if "findings" in result:
                    exec_.context.setdefault("findings", []).extend(result["findings"])
                if "technologies" in result:
                    exec_.context.setdefault("technologies", []).extend(result["technologies"])

            # adaptive planning
            self.planner.adapt_plan(exec_, exec_.context)

            logger.info("task completed: %s (%s)", task.name, task_id)
            return True

        except Exception as exc:  # noqa: BLE001
            task.error = str(exc)
            task.completed_at = time.monotonic()
            self._handle_task_failure(exec_, task, exc)
            return False

    def _handle_task_failure(self, exec_: WorkflowExecution, task: WorkflowTask, exc: Exception) -> None:
        strategy = task.failure_strategy
        if strategy == FailureStrategy.RETRY and task.retry_count < task.max_retries:
            task.retry_count += 1
            task.status = TaskStatus.RETRYING
            exec_.add_history("task_retrying", {"task_id": task.task_id, "retry": task.retry_count, "error": str(exc)})
            self._emit("task_retrying", exec_.execution_id, {"task_id": task.task_id, "retry": task.retry_count})
            logger.warning("task retrying: %s (attempt %d/%d)", task.name, task.retry_count, task.max_retries)
        elif strategy == FailureStrategy.SKIP or strategy == FailureStrategy.CONTINUE:
            task.status = TaskStatus.SKIPPED
            exec_.skipped_tasks.add(task.task_id)
            exec_.add_history("task_skipped", {"task_id": task.task_id, "reason": str(exc)})
            self._emit("task_skipped", exec_.execution_id, {"task_id": task.task_id, "reason": str(exc)})
            logger.info("task skipped: %s (%s)", task.name, str(exc))
        elif strategy == FailureStrategy.FALLBACK and task.fallback_task:
            task.status = TaskStatus.FAILED
            exec_.failed_tasks.add(task.task_id)
            # trigger fallback
            fb_task = exec_.tasks.get(task.fallback_task)
            if fb_task:
                fb_task.status = TaskStatus.PENDING
                exec_.add_history("fallback_triggered", {"task": task.task_id, "fallback": task.fallback_task})
        else:
            task.status = TaskStatus.FAILED
            exec_.failed_tasks.add(task.task_id)
            exec_.add_history("task_failed", {"task_id": task.task_id, "error": str(exc)})
            self._emit("task_failed", exec_.execution_id, {"task_id": task.task_id, "error": str(exc)})
            logger.error("task failed: %s (%s)", task.name, str(exc))

    def run_step(self, execution_id: str, max_tasks: int = 4) -> Dict[str, Any]:
        """Run one step: execute up to max_tasks runnable tasks. Returns step result."""
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None:
            return {"error": "execution not found"}
        if exec_.status != WorkflowStatus.RUNNING:
            return {"error": f"execution status is {exec_.status.value}"}

        runnable = self.get_runnable_tasks(execution_id)
        if not runnable:
            # check if all done
            if self._is_complete(exec_):
                self._complete_execution(exec_)
                return {"status": "completed", "progress": 100.0}
            # check for deadlock
            pending = [t for t in exec_.tasks.values() if t.status == TaskStatus.PENDING]
            if pending:
                return {"status": "waiting", "pending": len(pending), "runnable": 0}
            return {"status": "stalled", "progress": exec_.progress()}

        # execute up to max_tasks
        executed = 0
        for task in runnable[:max_tasks]:
            self.execute_task(execution_id, task.task_id)
            executed += 1

        return {
            "status": exec_.status.value,
            "executed": executed,
            "progress": exec_.progress(),
            "runnable_remaining": len(runnable) - executed,
        }

    def run_to_completion(self, execution_id: str, max_steps: int = 1000) -> Dict[str, Any]:
        """Run a workflow to completion. Returns final status."""
        for _ in range(max_steps):
            result = self.run_step(execution_id)
            if result.get("status") in ("completed", "failed", "cancelled"):
                break
            if result.get("status") in ("stalled", "waiting") and result.get("runnable", 1) == 0:
                # might be stuck; break
                break
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_:
            return {
                "execution_id": execution_id,
                "status": exec_.status.value,
                "progress": exec_.progress(),
                "completed": len(exec_.completed_tasks),
                "failed": len(exec_.failed_tasks),
                "skipped": len(exec_.skipped_tasks),
                "total": len(exec_.tasks),
            }
        return {"error": "execution not found"}

    def _is_complete(self, exec_: WorkflowExecution) -> bool:
        for task in exec_.tasks.values():
            if task.status in (TaskStatus.PENDING, TaskStatus.QUEUED, TaskStatus.RUNNING, TaskStatus.RETRYING):
                return False
        return True

    def _complete_execution(self, exec_: WorkflowExecution) -> None:
        if exec_.failed_tasks and not exec_.completed_tasks:
            exec_.status = WorkflowStatus.FAILED
        else:
            exec_.status = WorkflowStatus.COMPLETED
        exec_.completed_at = time.monotonic()
        exec_.add_history("completed", {"status": exec_.status.value})
        self._emit("workflow_completed", exec_.execution_id, {"status": exec_.status.value})
        logger.info("workflow completed: %s (%s)", exec_.execution_id, exec_.status.value)

    # -- recovery --

    def recover(self, execution_id: str) -> bool:
        """Attempt to recover a failed or stalled workflow."""
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None:
            return False
        if exec_.status not in (WorkflowStatus.FAILED, WorkflowStatus.PAUSED):
            return False
        exec_.status = WorkflowStatus.RECOVERING
        exec_.add_history("recovery_started")
        # reset failed tasks to pending for retry
        for tid in list(exec_.failed_tasks):
            task = exec_.tasks.get(tid)
            if task and task.retry_count < task.max_retries:
                task.status = TaskStatus.PENDING
                task.retry_count += 1
                exec_.failed_tasks.discard(tid)
        exec_.status = WorkflowStatus.RUNNING
        exec_.add_history("recovery_completed")
        self._emit("workflow_recovered", execution_id, {})
        return True

    # -- queries --

    def get_execution(self, execution_id: str) -> Optional[WorkflowExecution]:
        with self._lock:
            return self._executions.get(execution_id)

    def list_executions(self, status: Optional[WorkflowStatus] = None) -> List[Dict[str, Any]]:
        with self._lock:
            execs = list(self._executions.values())
        if status:
            execs = [e for e in execs if e.status == status]
        return [e.to_dict() for e in execs]

    def get_status(self, execution_id: str) -> Optional[Dict[str, Any]]:
        exec_ = self.get_execution(execution_id)
        if exec_ is None:
            return None
        return {
            "execution_id": execution_id,
            "status": exec_.status.value,
            "progress": exec_.progress(),
            "current_stage": exec_.current_stage,
            "completed": len(exec_.completed_tasks),
            "failed": len(exec_.failed_tasks),
            "skipped": len(exec_.skipped_tasks),
            "total": len(exec_.tasks),
            "target": exec_.target,
        }

    def get_task(self, execution_id: str, task_id: str) -> Optional[WorkflowTask]:
        with self._lock:
            exec_ = self._executions.get(execution_id)
        if exec_ is None:
            return None
        return exec_.tasks.get(task_id)

    # -- monitoring --

    def get_monitoring_data(self, execution_id: str) -> Dict[str, Any]:
        exec_ = self.get_execution(execution_id)
        if exec_ is None:
            return {}
        stages_status = []
        for stage in exec_.stages:
            stage_tasks = [exec_.tasks.get(t.task_id) for t in stage.tasks if t.task_id in exec_.tasks]
            completed = sum(1 for t in stage_tasks if t and t.status == TaskStatus.COMPLETED)
            failed = sum(1 for t in stage_tasks if t and t.status == TaskStatus.FAILED)
            stages_status.append({
                "name": stage.name,
                "total": len(stage.tasks),
                "completed": completed,
                "failed": failed,
                "status": "completed" if completed == len(stage.tasks) else "running" if any(
                    t and t.status == TaskStatus.RUNNING for t in stage_tasks) else "pending",
            })
        return {
            "execution_id": execution_id,
            "status": exec_.status.value,
            "progress": exec_.progress(),
            "stages": stages_status,
            "active_tasks": len([t for t in exec_.tasks.values() if t.status == TaskStatus.RUNNING]),
            "completed_tasks": len(exec_.completed_tasks),
            "failed_tasks": len(exec_.failed_tasks),
            "target": exec_.target,
            "started_at": exec_.started_at,
        }

    # -- events --

    def on_event(self, callback: Callable[[str, str, Any], None]) -> None:
        self._listeners.append(callback)

    def _emit(self, event_type: str, execution_id: str, data: Any) -> None:
        for cb in self._listeners:
            try:
                cb(event_type, execution_id, data)
            except Exception as exc:  # noqa: BLE001
                logger.error("workflow event listener failed: %s", exc)

    # -- history --

    def get_history(self, execution_id: str) -> List[Dict[str, Any]]:
        exec_ = self.get_execution(execution_id)
        if exec_ is None:
            return []
        return list(exec_.history)

    def get_all_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            execs = sorted(self._executions.values(), key=lambda e: e.started_at or 0, reverse=True)
        result = []
        for e in execs[:limit]:
            result.append({
                "execution_id": e.execution_id,
                "workflow_name": e.workflow_name,
                "target": e.target,
                "status": e.status.value,
                "progress": e.progress(),
                "started_at": e.started_at,
                "completed_at": e.completed_at,
            })
        return result

    # -- stats --

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            execs = list(self._executions.values())
        status_counts = {}
        for e in execs:
            status_counts[e.status.value] = status_counts.get(e.status.value, 0) + 1
        total_tasks = sum(len(e.tasks) for e in execs)
        completed_tasks = sum(len(e.completed_tasks) for e in execs)
        return {
            "total_executions": len(execs),
            "status_distribution": status_counts,
            "total_tasks": total_tasks,
            "completed_tasks": completed_tasks,
            "completion_rate": round(completed_tasks / total_tasks * 100, 1) if total_tasks > 0 else 0.0,
            "templates": len(self.planner._templates) if self.planner else 0,
        }


# ---------------------------------------------------------------------------
# Workflow builder (visual/manual)
# ---------------------------------------------------------------------------

class WorkflowBuilder:
    """Build workflows programmatically."""

    def __init__(self, name: str = "Custom Workflow"):
        self.definition = WorkflowDefinition(name=name)
        self._current_stage: Optional[WorkflowStage] = None
        self._stage_counter = 0

    def add_stage(self, name: str, parallel: bool = True,
                  conditions: Optional[List[WorkflowCondition]] = None) -> "WorkflowBuilder":
        self._stage_counter += 1
        stage = WorkflowStage(name=name, parallel=parallel, order=self._stage_counter,
                            conditions=conditions or [])
        self.definition.stages.append(stage)
        self._current_stage = stage
        return self

    def add_task(self, name: str, task_type: TaskType = TaskType.CUSTOM,
                 action: str = "", parameters: Optional[Dict[str, Any]] = None,
                 dependencies: Optional[List[str]] = None,
                 conditions: Optional[List[WorkflowCondition]] = None,
                 priority: int = 5, timeout: float = 300.0,
                 failure_strategy: FailureStrategy = FailureStrategy.RETRY,
                 max_retries: int = 3) -> "WorkflowBuilder":
        task = WorkflowTask(
            name=name, task_type=task_type, action=action,
            parameters=parameters or {}, dependencies=dependencies or [],
            conditions=conditions or [], priority=priority, timeout=timeout,
            failure_strategy=failure_strategy, max_retries=max_retries,
        )
        if self._current_stage is None:
            self.add_stage("Default")
        self._current_stage.tasks.append(task)
        return self

    def set_profile(self, profile: WorkflowProfile) -> "WorkflowBuilder":
        self.definition.profile = profile
        return self

    def set_max_concurrent(self, n: int) -> "WorkflowBuilder":
        self.definition.max_concurrent_tasks = n
        return self

    def build(self) -> WorkflowDefinition:
        return self.definition


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_workflow_engine(task_executor: Optional[Callable] = None) -> WorkflowEngine:
    return WorkflowEngine(task_executor=task_executor)


def create_workflow_planner() -> WorkflowPlanner:
    return WorkflowPlanner()


def create_workflow_builder(name: str = "Custom Workflow") -> WorkflowBuilder:
    return WorkflowBuilder(name=name)


__all__ = [
    "WorkflowStatus", "TaskStatus", "TaskType", "WorkflowProfile",
    "ConditionOperator", "FailureStrategy",
    "WorkflowCondition", "WorkflowTask", "WorkflowStage",
    "WorkflowDefinition", "WorkflowExecution", "WorkflowPlanner",
    "WorkflowEngine", "WorkflowBuilder",
    "create_workflow_engine", "create_workflow_planner", "create_workflow_builder",
]
