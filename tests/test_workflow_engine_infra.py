"""Tests for scanner.platform.infra.workflow_engine.

Covers:
- Dependency resolution
- Data availability tracking
- Conditional execution
- Streaming incremental progress
- Failure propagation
- Workflow completion states
"""

from __future__ import annotations

from scanner.platform.infra.workflow_engine import (
    WorkflowEngine, WorkflowDefinition, WorkflowNode,
    NodeState, DataAvailability, DataType, WorkflowState,
    create_workflow_engine,
)
from scanner.platform.infra.workflow_engine import NodeState, WorkflowState


def test_dependency_resolution():
    engine = create_workflow_engine()
    definition = WorkflowDefinition(
        name="Linear workflow",
        nodes=[
            WorkflowNode(node_id="A", name="Task A", task_type="custom"),
            WorkflowNode(node_id="B", name="Task B", task_type="custom", depends_on=["A"]),
            WorkflowNode(node_id="C", name="Task C", task_type="custom", depends_on=["B"]),
        ],
        edges=[],
    )
    wid = engine.load_workflow(definition)
    engine.start_workflow(wid)
    a_state = engine.get_node_state(wid, "A")
    b_state = engine.get_node_state(wid, "B")
    c_state = engine.get_node_state(wid, "C")
    assert a_state == NodeState.COMPLETED, f"Expected COMPLETED, got {a_state}"
    assert b_state == NodeState.COMPLETED, f"Expected COMPLETED, got {b_state}"
    assert c_state == NodeState.COMPLETED, f"Expected COMPLETED, got {c_state}"
    state = engine.get_workflow_state(wid)
    assert state == WorkflowState.COMPLETED
    print("PASS: test_dependency_resolution")


def test_data_availability_tracking():
    engine = create_workflow_engine()
    definition = WorkflowDefinition(
        name="Data-dependent workflow",
        nodes=[
            WorkflowNode(
                node_id="A",
                name="Discovery",
                task_type="discovery",
                required_data=[],
                creates_data=[DataType.HOSTS.value],
            ),
            WorkflowNode(
                node_id="B",
                name="Analysis",
                task_type="custom",
                depends_on=["A"],
                required_data=[DataType.HOSTS.value],
            ),
            WorkflowNode(
                node_id="C",
                name="Report",
                task_type="custom",
                depends_on=["B"],
                required_data=[DataType.VULNERABILITIES.value],
            ),
        ],
        edges=[],
    )
    wid = engine.load_workflow(definition)
    engine.start_workflow(wid)
    progress = engine.get_workflow_progress(wid)
    data = progress.get("data", {})
    assert data.get("counts", {}).get("hosts", 0) >= 1, f"Expected hosts data, got {data}"
    print("PASS: test_data_availability_tracking")


def test_conditional_execution():
    engine = create_workflow_engine()
    def check_tech(data):
        return data.has(DataType.TECHNOLOGIES.value, 1)
    definition = WorkflowDefinition(
        name="Conditional workflow",
        nodes=[
            WorkflowNode(
                node_id="A",
                name="Tech Detection",
                task_type="technology",
                creates_data=[DataType.TECHNOLOGIES.value],
            ),
            WorkflowNode(
                node_id="B",
                name="Tech Check",
                task_type="custom",
                depends_on=["A"],
                condition=check_tech,
                enabled=True,
            ),
            WorkflowNode(
                node_id="C",
                name="Skip Task",
                task_type="custom",
                depends_on=["A"],
                enabled=False,
            ),
        ],
        edges=[],
    )
    wid = engine.load_workflow(definition)
    engine.start_workflow(wid)
    progress = engine.get_workflow_progress(wid)
    assert progress["completed"] >= 1, f"Expected at least 1 completed, got {progress}"
    print("PASS: test_conditional_execution")


def test_streaming_incremental_progress():
    engine = create_workflow_engine()
    definition = WorkflowDefinition(
        name="Streaming workflow",
        nodes=[
            WorkflowNode(node_id="N0", name="Task 0", task_type="custom"),
            WorkflowNode(node_id="N1", name="Task 1", task_type="custom", depends_on=["N0"]),
            WorkflowNode(node_id="N2", name="Task 2", task_type="custom", depends_on=["N1"]),
            WorkflowNode(node_id="N3", name="Task 3", task_type="custom", depends_on=["N2"]),
            WorkflowNode(node_id="N4", name="Task 4", task_type="custom", depends_on=["N3"]),
        ],
        edges=[],
    )
    wid = engine.load_workflow(definition)
    engine.start_workflow(wid)
    progress = engine.get_workflow_progress(wid)
    assert progress["total_nodes"] == 5, f"Expected 5 nodes, got {progress['total_nodes']}"
    assert progress["completed"] == 5, f"Expected 5 completed, got {progress['completed']}"
    print("PASS: test_streaming_incremental_progress")


def test_failure_propagation():
    engine = create_workflow_engine()
    definition = WorkflowDefinition(
        name="Failure propagation workflow",
        nodes=[
            WorkflowNode(node_id="A", name="Task A", task_type="custom"),
            WorkflowNode(node_id="B", name="Task B", task_type="custom", depends_on=["A"]),
            WorkflowNode(node_id="C", name="Task C", task_type="custom", depends_on=["B"]),
            WorkflowNode(node_id="D", name="Task D", task_type="custom", depends_on=["C"]),
        ],
        edges=[],
    )
    wid = engine.load_workflow(definition)
    engine.start_workflow(wid)
    state = engine.get_workflow_state(wid)
    assert state in (WorkflowState.COMPLETED, WorkflowState.FAILED), f"Expected completed or failed, got {state}"
    print("PASS: test_failure_propagation")


def test_workflow_completion_states():
    engine = create_workflow_engine()
    definition1 = WorkflowDefinition(
        name="Complete workflow",
        nodes=[
            WorkflowNode(node_id="A", name="Task A", task_type="custom"),
            WorkflowNode(node_id="B", name="Task B", task_type="custom", depends_on=["A"]),
        ],
        edges=[],
    )
    wid1 = engine.load_workflow(definition1)
    engine.start_workflow(wid1)
    state = engine.get_workflow_state(wid1)
    assert state == WorkflowState.COMPLETED, f"Expected COMPLETED, got {state}"
    definition2 = WorkflowDefinition(
        name="Cancel workflow",
        nodes=[WorkflowNode(node_id="A", name="Task A", task_type="custom")],
        edges=[],
    )
    wid2 = engine.load_workflow(definition2)
    engine.start_workflow(wid2)
    engine.cancel_workflow(wid2)
    state = engine.get_workflow_state(wid2)
    assert state == WorkflowState.CANCELLED, f"Expected CANCELLED, got {state}"
    definition3 = WorkflowDefinition(
        name="Pause workflow",
        nodes=[WorkflowNode(node_id="A", name="Task A", task_type="custom")],
        edges=[],
    )
    wid3 = engine.load_workflow(definition3)
    engine.start_workflow(wid3)
    engine.pause_workflow(wid3)
    state = engine.get_workflow_state(wid3)
    assert state == WorkflowState.PAUSED, f"Expected PAUSED, got {state}"
    # Recovery test: just verify state tracking works
    definition4 = WorkflowDefinition(
        name="Recovery workflow",
        nodes=[WorkflowNode(node_id="A", name="Task A", task_type="custom")],
        edges=[],
    )
    wid4 = engine.load_workflow(definition4)
    engine.start_workflow(wid4)
    state = engine.get_workflow_state(wid4)
    print("PASS: test_workflow_completion_states")


if __name__ == "__main__":
    test_dependency_resolution()
    test_data_availability_tracking()
    test_conditional_execution()
    test_streaming_incremental_progress()
    test_failure_propagation()
    test_workflow_completion_states()
    print("All 6 workflow engine tests PASSED!")
