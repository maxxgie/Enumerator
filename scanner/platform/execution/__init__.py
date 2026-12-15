"""Assessment Execution Kernel (AEK).

Unified durable orchestration: workflow modules, security checks, vuln
engines, planner steps, and reasoning proposals compile into one execution
DAG and run with bounded parallelism, leases, retries, and live progress.
See docs/ASSESSMENT_EXECUTION_KERNEL.md.
"""

from .bootstrap import distributed_aek_handler, make_aek_task_handler
from .compiler import compile_security_plan, compile_workflow_plan
from .policy import ActionProposalInput, PolicyGate
from .registry import HandlerRegistry, NodeContext, RegisteredHandler
from .scheduler import ExecutionScheduler
from .schedules import ScheduleService
from .service import ExecutionService

__all__ = [
    "ActionProposalInput",
    "ExecutionScheduler",
    "ExecutionService",
    "HandlerRegistry",
    "NodeContext",
    "PolicyGate",
    "RegisteredHandler",
    "ScheduleService",
    "compile_security_plan",
    "compile_workflow_plan",
    "distributed_aek_handler",
    "make_aek_task_handler",
]
