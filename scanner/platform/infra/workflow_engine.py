"""Workflow Orchestration and Dependency Graph Layer.

This module implements a generic workflow engine that coordinates task
execution based on dependencies, data availability, and workflow state.
It is engine-agnostic: no reference to any scanner engine.

The workflow engine decides execution flow, not what the tasks do.
"""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("enumerator.infra.workflow_engine")

# ---------------------------------------------------------------------------
# Workflow state
# ---------------------------------------------------------------------------

class WorkflowState(Enum):
    CREATED = "created"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class NodeState(Enum):
    PENDING = "pending"       # waiting for dependencies
    READY = "ready"           # dependencies met, can run
    RUNNING = "running"       # submitted to scheduler
    COMPLETED = "completed"   # finished successfully
    FAILED = "failed"         # finished with error
    SKIPPED = "skipped"       # skipped (condition not met)
    BLOCKED = "blocked"       # blocked by failed dependency


# ---------------------------------------------------------------------------
# Data availability tracking
# ---------------------------------------------------------------------------

class DataType(str, Enum):
    DOMAINS = "domains"
    SUBDOMAINS = "subdomains"
    HOSTS = "hosts"
    URLS = "urls"
    ENDPOINTS = "endpoints"
    TECHNOLOGIES = "technologies"
    SERVICES = "services"
    VULNERABILITIES = "vulnerabilities"
    PORTS = "ports"
    CERTIFICATES = "certificates"
    CUSTOM = "custom"


@dataclass
class DataAvailability:
    """Tracks what data is available in the workflow."""

    counts: Dict[str, int] = field(default_factory=dict)
    items: Dict[str, List[Any]] = field(default_factory=dict)

    def add(self, data_type: str, items: Any = None) -> None:
        """Record available data."""
        if items is not None:
            if isinstance(items, (list, tuple, set)):
                new_items = list(items)
            else:
                new_items = [items]
            existing = self.items.setdefault(data_type, [])
            existing.extend(new_items)
            self.counts[data_type] = len(existing)
        else:
            self.counts[data_type] = self.counts.get(data_type, 0) + 1

    def has(self, data_type: str, min_count: int = 1) -> bool:
        """Check if data of a type is available."""
        return self.counts.get(data_type, 0) >= min_count

    def count(self, data_type: str) -> int:
        """Get count of available data."""
        return self.counts.get(data_type, 0)

    def get_items(self, data_type: str) -> List[Any]:
        """Get available items of a type."""
        return list(self.items.get(data_type, []))

    def snapshot(self) -> dict:
        return {
            "counts": dict(self.counts),
            "items": {k: len(v) for k, v in self.items.items()},
        }


# ---------------------------------------------------------------------------
# Workflow node
# ---------------------------------------------------------------------------

@dataclass
class WorkflowNode:
    """A node in the workflow dependency graph.

    Represents a task or stage that may depend on other nodes.
    """

    node_id: str = field(default_factory=lambda: f"node-{uuid.uuid4().hex[:8]}")
    name: str = ""
    description: str = ""

    # Task template (used to create actual tasks)
    task_type: str = ""
    task_name: str = ""
    callable: Optional[Callable] = None
    args: tuple = ()
    kwargs: dict = field(default_factory=dict)
    timeout: float = 300.0
    max_retries: int = 0
    priority: int = 0

    # Dependencies
    depends_on: List[str] = field(default_factory=list)  # node IDs
    required_data: List[str] = field(default_factory=list)  # data types required
    optional_data: List[str] = field(default_factory=list)  # optional data types
    min_data_count: Dict[str, int] = field(default_factory=dict)  # min count per data type

    # Conditions
    condition: Optional[Callable[[DataAvailability], bool]] = None
    enabled: bool = True

    # State
    state: NodeState = NodeState.PENDING
    task_id: Optional[str] = None  # actual task ID once submitted
    result: Any = None
    error: Optional[str] = None
    started_at: Optional[float] = None
    completed_at: Optional[float] = None

    # Conditional task creation
    creates_data: List[str] = field(default_factory=list)  # data types this node produces
    creates_nodes: List[str] = field(default_factory=list)  # node IDs this node can trigger


# ---------------------------------------------------------------------------
# Workflow edge (dependency)
# ---------------------------------------------------------------------------

@dataclass
class WorkflowEdge:
    """An edge in the dependency graph."""

    source: str  # source node ID
    target: str  # target node ID
    edge_type: str = "completion"  # "completion", "data", "optional"
    label: str = ""


# ---------------------------------------------------------------------------
# Workflow definition
# ---------------------------------------------------------------------------

@dataclass
class WorkflowDefinition:
    """Defines a complete workflow."""

    workflow_id: str = field(default_factory=lambda: f"wf-{uuid.uuid4().hex[:8]}")
    name: str = ""
    description: str = ""
    version: str = "1.0"

    # Nodes and edges
    nodes: List[WorkflowNode] = field(default_factory=list)
    edges: List[WorkflowEdge] = field(default_factory=list)

    # Configuration
    max_concurrent: int = 0  # 0 = unlimited
    execution_profile: str = "default"
    enabled_stages: Set[str] = field(default_factory=set)  # empty = all

    # Callbacks
    on_node_ready: Optional[Callable[[WorkflowNode], None]] = None
    on_node_completed: Optional[Callable[[WorkflowNode], None]] = None
    on_node_failed: Optional[Callable[[WorkflowNode], None]] = None
    on_workflow_completed: Optional[Callable[[], None]] = None

    def get_node(self, node_id: str) -> Optional[WorkflowNode]:
        for n in self.nodes:
            if n.node_id == node_id:
                return n
        return None

    def get_dependencies(self, node_id: str) -> List[str]:
        """Get direct dependencies of a node."""
        node = self.get_node(node_id)
        if node is None:
            return []
        deps = list(node.depends_on)
        # also from edges
        for edge in self.edges:
            if edge.target == node_id:
                deps.append(edge.source)
        return list(set(deps))

    def get_dependents(self, node_id: str) -> List[str]:
        """Get nodes that depend on this node."""
        dependents = []
        for edge in self.edges:
            if edge.source == node_id:
                dependents.append(edge.target)
        for node in self.nodes:
            if node_id in node.depends_on:
                dependents.append(node.node_id)
        return list(set(dependents))


# ---------------------------------------------------------------------------
# Dependency graph
# ---------------------------------------------------------------------------

class DependencyGraph:
    """Manages the dependency graph for a workflow."""

    def __init__(self, definition: WorkflowDefinition):
        self.definition = definition
        self._adjacency: Dict[str, Set[str]] = defaultdict(set)  # node -> dependents
        self._reverse: Dict[str, Set[str]] = defaultdict(set)  # node -> dependencies
        self._build()

    def _build(self) -> None:
        """Build adjacency lists from definition."""
        for node in self.definition.nodes:
            for dep in node.depends_on:
                self._reverse[node.node_id].add(dep)
                self._adjacency[dep].add(node.node_id)
        for edge in self.definition.edges:
            self._reverse[edge.target].add(edge.source)
            self._adjacency[edge.source].add(edge.target)

    def get_ready_nodes(self, completed: Set[str], data: DataAvailability) -> List[str]:
        """Get nodes whose dependencies are all completed and data requirements met."""
        ready = []
        for node in self.definition.nodes:
            if node.state not in (NodeState.PENDING, NodeState.READY):
                continue
            if not node.enabled:
                continue

            # check stage filter
            if self.definition.enabled_stages and node.name not in self.definition.enabled_stages:
                # if enabled_stages is set, only those stages run
                pass  # we'll handle this at a higher level

            # check dependencies (all must be completed)
            deps = self._reverse.get(node.node_id, set())
            if not deps.issubset(completed):
                continue

            # check required data
            data_ok = True
            for dt in node.required_data:
                min_count = node.min_data_count.get(dt, 1)
                if not data.has(dt, min_count):
                    data_ok = False
                    break
            if not data_ok:
                continue

            # check condition
            if node.condition is not None:
                try:
                    if not node.condition(data):
                        continue
                except Exception as exc:  # noqa: BLE001
                    logger.error("condition failed for node %s: %s", node.node_id, exc)
                    continue

            ready.append(node.node_id)
        return ready

    def get_blocked_nodes(self, failed: Set[str]) -> List[str]:
        """Get nodes blocked by failed dependencies."""
        blocked = []
        for node in self.definition.nodes:
            if node.state in (NodeState.COMPLETED, NodeState.FAILED, NodeState.SKIPPED, NodeState.BLOCKED):
                continue
            deps = self._reverse.get(node.node_id, set())
            if deps & failed:
                blocked.append(node.node_id)
        return blocked

    def topological_order(self) -> List[str]:
        """Return nodes in topological order."""
        in_degree = {n.node_id: len(self._reverse.get(n.node_id, set())) for n in self.definition.nodes}
        queue = deque([nid for nid, deg in in_degree.items() if deg == 0])
        order = []
        while queue:
            nid = queue.popleft()
            order.append(nid)
            for dependent in self._adjacency.get(nid, set()):
                in_degree[dependent] -= 1
                if in_degree[dependent] == 0:
                    queue.append(dependent)
        return order

    def has_cycle(self) -> bool:
        """Check if the graph has a cycle."""
        order = self.topological_order()
        return len(order) != len(self.definition.nodes)


# ---------------------------------------------------------------------------
# Workflow engine
# ---------------------------------------------------------------------------

class WorkflowEngine:
    """Orchestrates workflow execution based on dependencies and data.

    The engine:
    1. Loads a workflow definition
    2. Analyzes the dependency graph
    3. Checks data availability
    4. Creates and submits tasks to the scheduler
    5. Listens for results via events
    6. Updates dependency state
    7. Continues execution (streaming)
    """

    def __init__(
        self,
        scheduler: Any = None,
        event_bus: Any = None,
        max_concurrent: int = 0,
    ):
        self.scheduler = scheduler
        self.event_bus = event_bus
        self.max_concurrent = max(0, int(max_concurrent))

        self._workflows: Dict[str, WorkflowDefinition] = {}
        self._graphs: Dict[str, DependencyGraph] = {}
        self._data: Dict[str, DataAvailability] = {}
        self._states: Dict[str, WorkflowState] = {}
        self._lock = threading.RLock()
        self._running = False
        self._stop_requested = False
        self._dispatch_thread: Optional[threading.Thread] = None

        # node -> task_id mapping
        self._node_task_map: Dict[str, str] = {}  # node_id -> task_id
        self._task_node_map: Dict[str, str] = {}  # task_id -> node_id

        # statistics
        self._stats: Dict[str, Any] = {
            "workflows_loaded": 0,
            "workflows_completed": 0,
            "workflows_failed": 0,
            "nodes_submitted": 0,
            "nodes_completed": 0,
            "nodes_failed": 0,
            "nodes_skipped": 0,
            "data_updates": 0,
        }
        self._stats_lock = threading.Lock()

        # event subscriptions
        self._subscriptions: List[str] = []

    # -- lifecycle -----------------------------------------------------------

    def start(self) -> None:
        """Start the workflow engine."""
        if self._running:
            return
        self._running = True
        self._stop_requested = False

        # subscribe to task events if event bus available
        if self.event_bus is not None:
            self._subscribe_events()
            # bridge scheduler events to event bus
            if self.scheduler is not None and hasattr(self.scheduler, '_on_event'):
                original_on_event = self.scheduler._on_event
                def bridge(event):
                    if original_on_event is not None:
                        try:
                            original_on_event(event)
                        except Exception:  # noqa: BLE001
                            pass
                    if self.event_bus is not None:
                        try:
                            self.event_bus.publish(
                                event.type if hasattr(event, 'type') else str(event),
                                payload=getattr(event, 'data', {}),
                                source_component='scheduler',
                                source_task=getattr(event, 'data', {}).get('task_id') if isinstance(getattr(event, 'data', {}), dict) else None,
                            )
                        except Exception:  # noqa: BLE001
                            pass
                self.scheduler._on_event = bridge

        # start dispatch loop
        self._dispatch_thread = threading.Thread(
            target=self._dispatch_loop, daemon=True, name="workflow-engine"
        )
        self._dispatch_thread.start()
        logger.info("workflow engine started")

    def stop(self, wait: bool = True) -> None:
        """Stop the workflow engine."""
        self._stop_requested = True
        self._running = False
        if wait and self._dispatch_thread is not None:
            self._dispatch_thread.join(timeout=5.0)
        # unsubscribe
        if self.event_bus is not None:
            for sid in self._subscriptions:
                try:
                    self.event_bus.unsubscribe(sid)
                except Exception:  # noqa: BLE001
                    pass
            self._subscriptions.clear()
        logger.info("workflow engine stopped")

    def _subscribe_events(self) -> None:
        """Subscribe to task completion/failure events."""
        if self.event_bus is None:
            return
        # We need to import EventType; use string values
        try:
            from .event_bus import EventType
            task_completed = EventType.TASK_COMPLETED.value
            task_failed = EventType.TASK_FAILED.value
        except ImportError:
            task_completed = "task.completed"
            task_failed = "task.failed"

        sid1 = self.event_bus.subscribe(
            task_completed, self._on_task_completed, component="workflow-engine"
        )
        sid2 = self.event_bus.subscribe(
            task_failed, self._on_task_failed, component="workflow-engine"
        )
        self._subscriptions.extend([sid1, sid2])

    # -- workflow management -----------------------------------------------

    def load_workflow(self, definition: WorkflowDefinition) -> str:
        """Load a workflow definition. Returns workflow_id."""
        with self._lock:
            self._workflows[definition.workflow_id] = definition
            self._graphs[definition.workflow_id] = DependencyGraph(definition)
            self._data[definition.workflow_id] = DataAvailability()
            self._states[definition.workflow_id] = WorkflowState.CREATED
            with self._stats_lock:
                self._stats["workflows_loaded"] += 1
        logger.info("workflow loaded: %s (%s)", definition.workflow_id, definition.name)
        return definition.workflow_id

    def start_workflow(self, workflow_id: str) -> None:
        """Start a loaded workflow."""
        with self._lock:
            if workflow_id not in self._workflows:
                logger.error("workflow not found: %s", workflow_id)
                return
            self._states[workflow_id] = WorkflowState.RUNNING
        logger.info("workflow started: %s", workflow_id)
        self._process_workflow(workflow_id)

    def pause_workflow(self, workflow_id: str) -> None:
        with self._lock:
            if workflow_id in self._states:
                self._states[workflow_id] = WorkflowState.PAUSED
        logger.info("workflow paused: %s", workflow_id)

    def resume_workflow(self, workflow_id: str) -> None:
        with self._lock:
            if workflow_id in self._states and self._states[workflow_id] == WorkflowState.PAUSED:
                self._states[workflow_id] = WorkflowState.RUNNING
        logger.info("workflow resumed: %s", workflow_id)

    def cancel_workflow(self, workflow_id: str) -> None:
        with self._lock:
            if workflow_id in self._states:
                self._states[workflow_id] = WorkflowState.CANCELLED
        # cancel running tasks
        graph = self._graphs.get(workflow_id)
        if graph is not None:
            for node in graph.definition.nodes:
                if node.state == NodeState.RUNNING and node.task_id is not None:
                    if self.scheduler is not None:
                        try:
                            self.scheduler.cancel(node.task_id)
                        except Exception:  # noqa: BLE001
                            pass
        logger.info("workflow cancelled: %s", workflow_id)

    def get_workflow_state(self, workflow_id: str) -> Optional[WorkflowState]:
        with self._lock:
            return self._states.get(workflow_id)

    def get_workflow_progress(self, workflow_id: str) -> dict:
        """Get progress information for a workflow."""
        with self._lock:
            definition = self._workflows.get(workflow_id)
            if definition is None:
                return {}
            total = len(definition.nodes)
            completed = sum(1 for n in definition.nodes if n.state == NodeState.COMPLETED)
            failed = sum(1 for n in definition.nodes if n.state == NodeState.FAILED)
            running = sum(1 for n in definition.nodes if n.state == NodeState.RUNNING)
            pending = sum(1 for n in definition.nodes if n.state == NodeState.PENDING)
            ready = sum(1 for n in definition.nodes if n.state == NodeState.READY)
            skipped = sum(1 for n in definition.nodes if n.state == NodeState.SKIPPED)
            blocked = sum(1 for n in definition.nodes if n.state == NodeState.BLOCKED)
            pct = (completed / total * 100) if total > 0 else 0.0
            return {
                "workflow_id": workflow_id,
                "state": self._states.get(workflow_id, WorkflowState.CREATED).value,
                "total_nodes": total,
                "completed": completed,
                "failed": failed,
                "running": running,
                "pending": pending,
                "ready": ready,
                "skipped": skipped,
                "blocked": blocked,
                "progress_pct": round(pct, 2),
                "data": self._data.get(workflow_id, DataAvailability()).snapshot(),
            }

    # -- data management ----------------------------------------------------

    def add_data(self, workflow_id: str, data_type: str, items: Any = None) -> None:
        """Record available data for a workflow."""
        with self._lock:
            data = self._data.get(workflow_id)
            if data is None:
                return
            data.add(data_type, items)
            with self._stats_lock:
                self._stats["data_updates"] += 1
        logger.debug("data added to workflow %s: %s (count=%s)", workflow_id, data_type,
                     self._data[workflow_id].count(data_type))
        # trigger processing
        self._process_workflow(workflow_id)

    def get_data(self, workflow_id: str) -> DataAvailability:
        with self._lock:
            return self._data.get(workflow_id, DataAvailability())

    # -- processing ---------------------------------------------------------

    def _process_workflow(self, workflow_id: str) -> None:
        """Process a workflow: find ready nodes and submit them."""
        with self._lock:
            definition = self._workflows.get(workflow_id)
            graph = self._graphs.get(workflow_id)
            data = self._data.get(workflow_id)
            state = self._states.get(workflow_id)
            if definition is None or graph is None or data is None:
                return
            if state not in (WorkflowState.RUNNING, WorkflowState.CREATED):
                return
            if state == WorkflowState.CREATED:
                self._states[workflow_id] = WorkflowState.RUNNING

            # update node states: pending -> ready if dependencies met
            completed_ids = {n.node_id for n in definition.nodes if n.state == NodeState.COMPLETED}
            failed_ids = {n.node_id for n in definition.nodes if n.state == NodeState.FAILED}

            # mark blocked nodes
            for nid in graph.get_blocked_nodes(failed_ids):
                node = definition.get_node(nid)
                if node is not None and node.state == NodeState.PENDING:
                    node.state = NodeState.BLOCKED
                    node.error = "blocked by failed dependency"

            # find ready nodes
            ready_ids = graph.get_ready_nodes(completed_ids, data)

            # handle conditional execution: skip nodes whose condition is False
            for nid in ready_ids:
                node = definition.get_node(nid)
                if node is None:
                    continue
                # check enabled_stages filter
                if definition.enabled_stages and node.name not in definition.enabled_stages:
                    node.state = NodeState.SKIPPED
                    with self._stats_lock:
                        self._stats["nodes_skipped"] += 1
                    ready_ids = [r for r in ready_ids if r != nid]
                    continue
                # check node-level enabled
                if not node.enabled:
                    node.state = NodeState.SKIPPED
                    with self._stats_lock:
                        self._stats["nodes_skipped"] += 1
                    ready_ids = [r for r in ready_ids if r != nid]

            # check concurrency limit
            running_count = sum(1 for n in definition.nodes if n.state == NodeState.RUNNING)
            if self.max_concurrent > 0:
                available_slots = self.max_concurrent - running_count
                if available_slots <= 0:
                    return
                ready_ids = ready_ids[:available_slots]

            # submit ready nodes
            for nid in ready_ids:
                node = definition.get_node(nid)
                if node is None:
                    continue
                self._submit_node(workflow_id, node)

            # check workflow completion
            self._check_completion(workflow_id)

    def _submit_node(self, workflow_id: str, node: WorkflowNode) -> None:
        """Submit a workflow node as a task to the scheduler."""
        node.state = NodeState.READY
        # create task via scheduler
        if self.scheduler is not None:
            try:
                # Build task kwargs
                task_kwargs = {
                    "task_type": node.task_type or node.name,
                    "task_name": node.task_name or node.name,
                    "callable": node.callable,
                    "args": node.args,
                    "kwargs": node.kwargs,
                    "timeout": node.timeout,
                    "max_retries": node.max_retries,
                    "priority": node.priority,
                }
                # Try submit_task with a Task object first
                try:
                    from .task_layer import Task
                    task = Task(**task_kwargs)
                    tid = self.scheduler.submit_task(task)
                except Exception:
                    # Fallback to convenience submit
                    tid = self.scheduler.submit(**task_kwargs)
                node.task_id = tid
                node.state = NodeState.RUNNING
                node.started_at = time.monotonic()
                self._node_task_map[node.node_id] = tid
                self._task_node_map[tid] = node.node_id
                with self._stats_lock:
                    self._stats["nodes_submitted"] += 1
                logger.info("node submitted: %s -> task %s", node.node_id, tid)
            except Exception as exc:  # noqa: BLE001
                node.state = NodeState.FAILED
                node.error = str(exc)
                logger.error("failed to submit node %s: %s", node.node_id, exc)
        else:
            # no scheduler; mark as completed immediately (for testing)
            node.state = NodeState.COMPLETED
            node.completed_at = time.monotonic()
            self._on_node_completed_internal(workflow_id, node)

        # callback
        if self._workflows[workflow_id].on_node_ready is not None:
            try:
                self._workflows[workflow_id].on_node_ready(node)
            except Exception:  # noqa: BLE001
                pass

    def _on_task_completed(self, event: Any) -> None:
        """Handle task completion event."""
        task_id = getattr(event, "source_task", None)
        if task_id is None:
            # try payload
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                task_id = payload.get("task_id")
        if task_id is None:
            return

        node_id = self._task_node_map.get(task_id)
        if node_id is None:
            return

        # find workflow
        workflow_id = None
        for wid, defn in self._workflows.items():
            for node in defn.nodes:
                if node.node_id == node_id:
                    workflow_id = wid
                    break
            if workflow_id:
                break

        if workflow_id is None:
            return

        with self._lock:
            definition = self._workflows.get(workflow_id)
            if definition is None:
                return
            node = definition.get_node(node_id)
            if node is None:
                return
            node.state = NodeState.COMPLETED
            node.completed_at = time.monotonic()
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict) and "result" in payload:
                node.result = payload["result"]
            else:
                node.result = payload
            with self._stats_lock:
                self._stats["nodes_completed"] += 1

            # produce data
            for dt in node.creates_data:
                items = None
                if isinstance(node.result, (list, tuple, set)):
                    items = node.result
                self.add_data(workflow_id, dt, items)

            # trigger created nodes
            for created_nid in node.creates_nodes:
                created_node = definition.get_node(created_nid)
                if created_node is not None:
                    created_node.state = NodeState.PENDING

            # callback
            if definition.on_node_completed is not None:
                try:
                    definition.on_node_completed(node)
                except Exception:  # noqa: BLE001
                    pass

            # publish result event to event bus
            if self.event_bus is not None:
                try:
                    from .event_bus import EventType
                    self.event_bus.publish(
                        EventType.RESULT_CREATED.value,
                        payload={"node_id": node_id, "task_id": task_id, "result": node.result},
                        source_component="workflow-engine",
                        source_task=task_id,
                    )
                except Exception:  # noqa: BLE001
                    pass

        # reprocess workflow
        self._process_workflow(workflow_id)

    def _on_task_failed(self, event: Any) -> None:
        """Handle task failure event."""
        task_id = getattr(event, "source_task", None)
        if task_id is None:
            payload = getattr(event, "payload", None)
            if isinstance(payload, dict):
                task_id = payload.get("task_id")
        if task_id is None:
            return

        node_id = self._task_node_map.get(task_id)
        if node_id is None:
            return

        workflow_id = None
        for wid, defn in self._workflows.items():
            for node in defn.nodes:
                if node.node_id == node_id:
                    workflow_id = wid
                    break
            if workflow_id:
                break

        if workflow_id is None:
            return

        with self._lock:
            definition = self._workflows.get(workflow_id)
            if definition is None:
                return
            node = definition.get_node(node_id)
            if node is None:
                return
            node.state = NodeState.FAILED
            node.error = getattr(event, "error", None) or str(getattr(event, "payload", ""))
            with self._stats_lock:
                self._stats["nodes_failed"] += 1

            # callback
            if definition.on_node_failed is not None:
                try:
                    definition.on_node_failed(node)
                except Exception:  # noqa: BLE001
                    pass

        # reprocess workflow (may unblock other paths or mark blocked)
        self._process_workflow(workflow_id)

    def _check_completion(self, workflow_id: str) -> None:
        """Check if workflow is complete."""
        with self._lock:
            definition = self._workflows.get(workflow_id)
            if definition is None:
                return
            states = [n.state for n in definition.nodes]
            if all(s in (NodeState.COMPLETED, NodeState.SKIPPED, NodeState.FAILED, NodeState.BLOCKED) for s in states):
                # workflow done
                if any(s == NodeState.FAILED for s in states):
                    self._states[workflow_id] = WorkflowState.FAILED
                    with self._stats_lock:
                        self._stats["workflows_failed"] += 1
                else:
                    self._states[workflow_id] = WorkflowState.COMPLETED
                    with self._stats_lock:
                        self._stats["workflows_completed"] += 1
                # callback
                if definition.on_workflow_completed is not None:
                    try:
                        definition.on_workflow_completed()
                    except Exception:  # noqa: BLE001
                        pass
                # publish system event
                if self.event_bus is not None:
                    try:
                        from .event_bus import EventType
                        self.event_bus.publish(
                            EventType.SYSTEM_STARTUP.value if False else "workflow.completed",
                            payload={"workflow_id": workflow_id},
                            source_component="workflow-engine",
                        )
                    except Exception:  # noqa: BLE001
                        pass
                logger.info("workflow completed: %s", workflow_id)

    def _on_node_completed_internal(self, workflow_id: str, node: WorkflowNode) -> None:
        """Internal handler when a node completes without scheduler."""
        for dt in node.creates_data:
            self.add_data(workflow_id, dt, None)
        self._process_workflow(workflow_id)

    def _dispatch_loop(self) -> None:
        """Background loop that periodically processes all running workflows."""
        while not self._stop_requested:
            with self._lock:
                running_workflows = [
                    wid for wid, st in self._states.items()
                    if st == WorkflowState.RUNNING
                ]
            for wid in running_workflows:
                self._process_workflow(wid)
            time.sleep(0.5)

    # -- queries -------------------------------------------------------------

    def get_stats(self) -> dict:
        with self._stats_lock:
            return dict(self._stats)

    def list_workflows(self) -> List[str]:
        with self._lock:
            return list(self._workflows.keys())

    def get_node_state(self, workflow_id: str, node_id: str) -> Optional[NodeState]:
        with self._lock:
            definition = self._workflows.get(workflow_id)
            if definition is None:
                return None
            node = definition.get_node(node_id)
            if node is None:
                return None
            return node.state

    # -- context manager -----------------------------------------------------

    def __enter__(self) -> "WorkflowEngine":
        self.start()
        return self

    def __exit__(self, *exc) -> None:
        self.stop(wait=True)


# ---------------------------------------------------------------------------
# Convenience factory
# ---------------------------------------------------------------------------

def create_workflow_engine(
    scheduler: Any = None,
    event_bus: Any = None,
    max_concurrent: int = 0,
) -> WorkflowEngine:
    return WorkflowEngine(
        scheduler=scheduler,
        event_bus=event_bus,
        max_concurrent=max_concurrent,
    )


# ---------------------------------------------------------------------------
# Workflow builder (helper for creating workflows)
# ---------------------------------------------------------------------------

class WorkflowBuilder:
    """Helper to build workflows fluently."""

    def __init__(self, name: str = "", description: str = ""):
        self._definition = WorkflowDefinition(name=name, description=description)
        self._nodes: Dict[str, WorkflowNode] = {}

    def add_node(self, node: WorkflowNode) -> "WorkflowBuilder":
        self._definition.nodes.append(node)
        self._nodes[node.node_id] = node
        return self

    def add_edge(self, source: str, target: str, edge_type: str = "completion", label: str = "") -> "WorkflowBuilder":
        self._definition.edges.append(WorkflowEdge(source=source, target=target, edge_type=edge_type, label=label))
        return self

    def set_max_concurrent(self, n: int) -> "WorkflowBuilder":
        self._definition.max_concurrent = n
        return self

    def set_profile(self, profile: str) -> "WorkflowBuilder":
        self._definition.execution_profile = profile
        return self

    def build(self) -> WorkflowDefinition:
        return self._definition


__all__ = [
    "WorkflowEngine",
    "WorkflowDefinition",
    "WorkflowNode",
    "WorkflowEdge",
    "DependencyGraph",
    "DataAvailability",
    "DataType",
    "WorkflowState",
    "NodeState",
    "WorkflowBuilder",
    "create_workflow_engine",
]
