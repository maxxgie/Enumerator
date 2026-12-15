# Assessment Execution Kernel (AEK) — Implementation Plan

> **Status:** proposal, not yet implemented.
> **Parent review:** architectural review recommending one major upgrade — a unified
> durable execution plane that (a) replaces the five fragmented execution mechanisms
> (`WorkflowEngine`, DB `Task` queue, in-process `ScanQueue`, legacy `Job` queue,
> `DistributedRunner`) and three schedulers, and (b) closes the reasoning loop
> (sense → reason → act → verify → learn) inside existing scope/authorization gates.
> **Rule for every step below:** scope/authorization stay fail-closed. If AEK and
> `scope.py` / `Authorization.enforce()` ever disagree, AEK loses.

---

## 0. Ground rules

1. **No runner rewrites.** Every existing module runner becomes a *handler*. AEK
   schedules, leases, retries, and reports; handlers keep doing detection.
2. **Strangler, not big-bang.** Old entry points (`WorkflowEngine.run()`,
   `ModuleRunner`, `tasks worker`, `schedule run`) keep their signatures and become
   adapters delegating to AEK. Legacy paths are deleted only after the parity
   harness (§11) passes.
3. **Additive schema only.** New tables, no destructive changes. Alembic catches up
   from v32 (migrations) / v39 (code) to v40 in this workstream.
4. **SQLite-first, Postgres-honest.** Single-node SQLite: parallel dispatch,
   serialized writes. Multi-worker: PostgreSQL only — stated explicitly, not
   discovered by operators (today `DistributedRunner` refuses non-Postgres silently
   in practice because it has no handlers).
5. **Observe-only reasoning by default.** The adaptive-reasoning bridge records
   proposals without executing until a program opts in (§7).

---

## 1. Target architecture

```
 CLI scan ───► ┌──────────────────────────────────────────────────┐
 GUI run ────► │              ExecutionService                     │
 Schedule ───► │  compile(plan) → Execution + ExecutionNodes (DAG) │
 Reasoning ──► │  propose(actions) → PolicyGate → enqueue nodes    │
               └───────┬──────────────────┬──────────────────┬────┘
                       │                  │                  │
                ┌──────▼──────┐   ┌───────▼────────┐  ┌──────▼───────┐
                │ NodeStore   │   │ HandlerRegistry│  │ EventBus / WS│
                │ Execution*  │   │ workflow mods  │  │ persisted    │
                │ reuses Task │   │ security/vuln  │  │ + realtime.py│
                └─────────────┘   │ planner steps  │  └──────────────┘
                                  │ crawl tasks    │
                                  └────────────────┘
 PolicyGate = ProgramScope/scope.allow + Authorization.enforce()
            + confidence threshold + per-program budget + mode(auto|approve|observe)
```

### 1.1 Core concepts

| Concept | Meaning |
|---|---|
| `Execution` | One run (one `scan full`, one schedule firing, one GUI module run). Owns program, root, trigger (`manual`/`schedule`/`reasoning`/`api`), status, budget. |
| `ExecutionNode` | One schedulable unit. Kind examples: `workflow:recon`, `security:headers`, `vuln:access_control`, `planner:step_3`, `crawl_enqueue`, `report:pdf`. |
| `Handler` | Async callable `(NodeContext) -> dict` registered per kind. Today's `ModuleSpec.runner(WorkflowContext)` is the first handler family. |
| `ActionProposal` | Reasoning output awaiting the PolicyGate: `{engine, target_ref, hypothesis_id, confidence, est_cost}`. |
| Idempotency key | `sha256(program_id|root|kind|input_hash)`. Re-compiling a completed key returns the stored result — preserves today's skip-if-completed semantics (`scanner/workflow/engine.py:101-103`). |

### 1.2 Node lifecycle

```
pending ──► ready ──► claimed/running ──► completed ──► (result stored by idempotency key)
   ▲            │            │
   │            │            ├─► failed ──► retry (backoff) ──► dead (DLQ, attempts exhausted)
   │            │            ├─► cancelled (run cancelled / lease lost → result discarded)
   └─ blocked ──┘            └─► timed_out ──► retry or dead
   (deps unmet)
```

---

## 2. Schema (Alembic v33 → v40, additive)

Catch-up strategy: **first** land one migration per missed version boundary that
is purely additive (`add_column` with server defaults), verified against a copy of
a real v32-schema DB, **then** add AEK tables at v40. The runtime shim
`_ensure_program_columns` (`scanner/core/db.py:249-320`) stays for one release and
is deleted only after the catch-up migrations pass on fixture DBs.

```python
# scanner/core/db_models.py — append; do not edit existing models in this step

class Execution(Base):
    __tablename__ = "executions"
    id = Column(Integer, primary_key=True)
    program_id = Column(Integer, ForeignKey("programs.id"), index=True, nullable=False)
    root = Column(String, nullable=False)
    trigger = Column(String, nullable=False)          # manual|schedule|reasoning|api
    status = Column(String, nullable=False, default="pending")  # pending|running|completed|failed|cancelled
    config_snapshot = Column(JSON, nullable=False, default=dict)  # Settings.model_dump() at compile time
    budget = Column(JSON, nullable=False, default=dict)           # {max_nodes, max_seconds, max_active_probes}
    created_at = Column(DateTime, default=datetime.utcnow, index=True)
    finished_at = Column(DateTime, nullable=True)
    error = Column(Text, nullable=True)

class ExecutionNode(Base):
    __tablename__ = "execution_nodes"
    id = Column(Integer, primary_key=True)
    execution_id = Column(Integer, ForeignKey("executions.id"), index=True, nullable=False)
    # Nullable FK to the existing Task substrate (db_models.py Task, ~938-956):
    task_id = Column(Integer, ForeignKey("tasks.id"), nullable=True, index=True)
    node_key = Column(String, nullable=False)         # stable within an execution, e.g. "security:headers"
    kind = Column(String, nullable=False, index=True) # handler registry key
    deps = Column(JSON, nullable=False, default=list) # node_keys
    input_ref = Column(JSON, nullable=False, default=dict)  # typed inputs (asset ids, param ids, …)
    idempotency_key = Column(String, nullable=False, index=True)
    status = Column(String, nullable=False, default="pending", index=True)
    attempts = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    timeout_s = Column(Integer, nullable=False, default=600)
    requires_authorized = Column(Boolean, nullable=False, default=False)
    concurrency_class = Column(String, nullable=False, default="network")  # network|browser|cpu|io
    result = Column(JSON, nullable=True)
    error = Column(Text, nullable=True)
    heartbeat_at = Column(DateTime, nullable=True, index=True)
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    __table_args__ = (
        UniqueConstraint("execution_id", "node_key", name="uq_execution_node_key"),
        UniqueConstraint("idempotency_key", name="uq_node_idempotency"),
    )
```

Notes:

- `Task`/`TaskRun` are **reused**, not replaced: each claimed node gets a `Task`
  row so existing queue stats, DLQ, and heartbeat tooling keep working.
- `ActionProposal` table mirrors the node fields plus
  `{hypothesis_id, confidence, est_cost, disposition: pending|approved|rejected|executed, decided_by}`.
- Indexes: `(status, heartbeat_at)` for lease reclaim scans; `(program_id, created_at)` for history.

---

## 3. `scanner/core/execution_store.py` — first god-class extraction

Move execution persistence out of `Database` (7,159 lines, 455 methods) into a
focused store; `Database` gains thin delegating methods so existing callers
(`db.workflow_get/set`, `db.enqueue_task`, …) are untouched in phase 1.

```python
class ExecutionStore:
    """All DB access for Execution/ExecutionNode/ActionProposal. Phase-1 slice
    of the db.py decomposition; later roadmapped domains follow this pattern."""

    def create_execution(self, program_id, root, trigger, config_snapshot, budget) -> Execution: ...
    def add_node(self, execution_id, *, node_key, kind, deps, input_ref,
                 requires_authorized, concurrency_class, timeout_s) -> ExecutionNode: ...
        # computes idempotency_key; on unique-conflict returns the existing node

    def claim_ready_nodes(self, execution_id, *, kinds_ok=True) -> list[ExecutionNode]:
        """Atomic claim, modelled on claim_task (db.py:6193-6215):
        one UPDATE ... WHERE id = (SELECT ... WHERE status='ready' ...) RETURNING.
        SQLite single-node: called only by the scheduler task (serialized)."""

    def complete_node(self, node_id, result) -> None: ...   # + TaskRun row + event
    def fail_node(self, node_id, error, *, retryable=True) -> None: ...  # backoff or dead
    def reclaim_expired_leases(self, *, lease_s=120) -> int: ...
    def execution_status(self, execution_id) -> dict: ...
        # {status, counts: {pending,ready,running,completed,failed,dead,blocked}, nodes: [...]}
```

Serialized-writes rule (SQLite safety): dispatch may be parallel, but
`complete_node`/`fail_node` writes funnel through one writer (`asyncio.Lock` in
process; in Postgres multi-worker mode the guarded UPDATE is the serialization).

---

## 4. Handler registry — `scanner/platform/execution/registry.py` (new package)

```python
@dataclass
class NodeContext:
    db: Database
    program_id: int
    root: str
    cfg_dict: dict
    scope: object
    audit: object
    metrics: object
    input_ref: dict          # NEW: typed node inputs (asset/param/endpoint ids)
    execution_id: int
    node_key: str
    attempt: int             # 1-based, for handlers that must know

Handler = Callable[[NodeContext], Awaitable[dict]]

class HandlerRegistry:
    def register(self, kind: str, handler: Handler, *,
                 requires_authorized=False, concurrency_class="network",
                 default_timeout_s=600, max_attempts=3) -> None: ...
    def get(self, kind: str) -> RegisteredHandler: ...   # raises KeyError with kind list
```

Registration sources (built in `scanner/platform/execution/bootstrap.py`,
called once at app/CLI startup — replacing today's zero-handler `tasks worker`,
`scanner/main.py:3774-3778`):

| Source | Kind pattern | Notes |
|---|---|---|
| `scanner/workflow/workflows.py` `MODULES` (`ModuleSpec`) | `workflow:<name>` | Runner signature unchanged; `WorkflowContext` ↔ `NodeContext` adapter maps fields. Deps copied from `ModuleSpec.dependencies`. |
| `scanner/security/engine.py` registry (57 modules) | `security:<module>` | One node per module; `all` compiles to 57 nodes with no interdeps (parallel). Opt-in modules get `requires_authorized=True`. |
| `scanner/platform/vuln/*` engines (`csrf`, `access_control`, `business_logic`, `vuln_research`, `mutation`, …) | `vuln:<engine>` | Same engines `planner_execution` already calls. |
| `scanner/platform/vuln/planner_execution.py` steps | `planner:<step_id>` | Each step in a `TestPlanner` plan becomes a node; today `execute_plan()` runs them sequentially inline — AEK runs the DAG. Manual/security-module steps that are reported "skipped" today (`planner_execution.py:140-149`) become explicit `blocked` nodes with a reason, not silent skips. |
| `scanner/platform/crawl/` (`CrawlerTaskWorker`) | `crawl:enqueue`, `crawl:run` | Existing crawl queue subclass becomes handlers. |
| `scanner/reporting/` | `report:<fmt>` | JSON/CSV/MD/HTML/XML/SARIF/PDF as separate kinds (PDF failure currently silent — node records `failed` with error). |
| `scanner/platform/ops/plugins.py` entry points | `plugin:<group>:<name>` | Fingerprint plugins register handlers; exceptions at load are recorded as registry warnings, not swallowed silently. |

**Retirement in this step:** `security_legacy` (`workflows.py:422-473`) is mapped
to `security:*` kinds for one release behind the parity harness, then deleted.
Legacy `Job` queue (`db.py:5282-5308`): immediately make `claim_job` atomic
(same guarded-UPDATE pattern as `claim_task`) as a stopgap, then stop writing
`Job` rows once nodes land; delete after one release.

---

## 5. Compiler — `scanner/platform/execution/compiler.py`

Turns an operator intent into a DAG. Pure function over (plan, program state);
no I/O beyond reading completed-node results by idempotency key.

```python
def compile_workflow(db, program_id, root, selected_modules, *, force=False) -> ExecutionPlan: ...
    # ModuleSpec deps → topo order (reuse WorkflowEngine._order logic);
    # completed deps (workflow_get status == completed, unless force) pruned,
    # their results recorded as satisfied inputs.

def compile_security(db, program_id, root, modules: list[str] | "all") -> ExecutionPlan: ...
def compile_planner_plan(db, program_id, root, plan) -> ExecutionPlan: ...
def compile_scheduled_workflow(db, schedule) -> ExecutionPlan: ...  # §8
```

Each `ExecutionPlan` is `{nodes: [{node_key, kind, deps, input_ref, requires_authorized, concurrency_class, timeout_s}], budget}`.
`ExecutionService.create_execution()` persists it via `ExecutionStore` (§3) and
returns the `Execution`. Compilation performs the **first** PolicyGate check
(compile-time): a node requiring authorization for a root/action without coverage
is compiled as `blocked` with `error="not authorized: <action> on <root>"` —
visible in status, never silently dropped, never executed.

---

## 6. Scheduler — `scanner/platform/execution/scheduler.py`

Replaces the sequential loop in `scanner/workflow/engine.py:95-123` and the
three existing schedulers.

```python
class ExecutionScheduler:
    """Level-parallel DAG runner.
    - ready = deps completed and node pending
    - per-class semaphores: network=32/host-capped, browser=2, cpu=4, io=16
      (values from Settings concurrency keys, §12)
    - per-node asyncio.wait_for(timeout_s); exponential backoff with jitter:
      delay = min(base * 2**attempt, cap) * uniform(0.5, 1.5)
      (replaces dead `time.sleep(min(delay, 0.0))` in tasks.py:219-222)
    - heartbeat thread per running node → ExecutionNode.heartbeat_at
    - cancellation: cancel_event → running handlers cancelled, nodes → cancelled,
      execution → cancelled; completed nodes keep results (resumable)
    """

    async def run(self, execution_id: int) -> ExecutionResult: ...
    async def _dispatch_ready(self, execution) -> None: ...   # claim + spawn
    async def _on_node_done(self, node, result_or_exc) -> None: ...  # §3 writes, unblock dependents
```

Modes:

- **In-process (default, SQLite):** scheduler runs as an asyncio task in the
  `scan`/`gui` process. One scheduler per process; writes serialized (§3).
- **Worker (PostgreSQL):** `DistributedRunner` gains real handlers from the same
  `HandlerRegistry`; workers claim nodes via `claim_ready_nodes`; lease loss
  discards results (existing semantics, `distributed_runner.py:85-138`).
  Enforced: worker mode refuses non-Postgres with a clear error at startup.

Progress events (§9) are emitted on every transition:
`node.claimed/completed/failed/blocked`, `execution.completed/failed/cancelled`.

---

## 7. Reasoning bridge — closing the loop, safely

Files: `scanner/platform/vuln/execution_bridge.py` (new), touching
`adaptive_reasoning.py` (`run_cycle`, ~666), `hypotheses.py`, `planner_execution.py`.

```python
@dataclass
class ActionProposal:
    engine_kind: str            # e.g. "vuln:access_control", "workflow:active_confirm"
    target_ref: dict            # {asset_id / endpoint_id / root}
    hypothesis_id: int | None
    confidence: float           # 0..1 from adaptive ranking
    est_cost: dict              # {nodes, active_probes, est_seconds}

class PolicyGate:
    def decide(self, proposal, *, program_id, root, cfg) -> tuple[Disposition, str]: ...
        # 1. scope: ProgramScope/scope.allow covers target (deny-wins)
        # 2. authorization: Authorization.covers(root, action) if active probe
        # 3. confidence >= settings.reasoning_min_confidence (default 0.7)
        # 4. budget: execution budget + program daily active-probe budget
        # 5. mode: cfg.reasoning_mode → observe (record only) | approve | auto
        # returns ("reject"|"pending_approval"|"approved", reason) — always with reason
```

Flow per cycle:

1. `adaptive_reasoning.run_cycle()` runs as today (no requests) and additionally
   emits ranked `ActionProposal`s into `ActionProposal` rows.
2. `PolicyGate.decide()` per proposal. Rejections/pending approvals are stored
   with reasons and surfaced in CLI/GUI (§9) — operators see *why*, which fixes
   today's "silently skipped" opacity.
3. Approved proposals compile (§5) into nodes of a **child Execution**
   (`trigger="reasoning"`, `parent_execution_id` links back — add nullable column).
4. Scheduler (§6) runs them; `active_confirm`/`validate` node kinds verify inline.
5. Outcomes call the existing idempotent learning path (`record_outcome`) so the
   next cycle ranks with ground truth.

Defaults: `reasoning_mode=observe`, `reasoning_min_confidence=0.7`,
`reasoning_daily_active_probe_budget=0` (i.e. auto mode still cannot send active
probes until an operator sets a budget **and** an authorization covers the action).
Changing mode to `auto` is a per-program setting, audited.

---

## 8. Unified schedules — `scanner/platform/execution/schedules.py`

One `ScheduleService` replaces `tasks.Scheduler`, `infra/scheduler.run_due`, and
`ReportPlatform` file schedules:

- Storage: existing schedule DB entities (cron string + ISO `next_run`); one
  canonical `next_run` computation (`croniter` is already a dependency).
- Payloads stored on the schedule row and passed whole to `compile_*`
  (fixes the payload drop at `tasks.py:184`).
- Loop: a single asyncio task (in-process mode) or worker check (Postgres mode)
  ticking every 30s: `due = schedules where next_run <= now and enabled` →
  `ExecutionService.create_execution(trigger="schedule", payload)` → advance
  `next_run` (skip missed firings, never burst-catch-up).
- `report run-due` and `monitor` schedules become schedule kinds compiling
  `report:*` / `workflow:monitoring` plans — no stub lambdas (`main.py:738-828`).

---

## 9. API, CLI, GUI surface

### 9.1 ExecutionService (single entry point)

```python
class ExecutionService:
    async def run_workflow(self, program_id, root, modules, *, force=False, trigger="manual") -> Execution
    async def run_security(self, program_id, root, modules) -> Execution
    async def run_planner_plan(self, program_id, root, plan_id) -> Execution
    def status(self, execution_id) -> dict          # ExecutionStore.execution_status
    def cancel(self, execution_id) -> None
    def list_executions(self, program_id, *, limit, offset) -> list[Execution]
    def proposals(self, program_id, *, disposition=None) -> list[ActionProposal]
    def decide_proposal(self, proposal_id, *, approve: bool, decided_by: str) -> None  # approve mode
```

### 9.2 Adapters (keep old signatures working)

| Old entry point | New behaviour |
|---|---|
| `WorkflowEngine.run(selected)` (`engine.py:95`) | `compile_workflow` + scheduler; returns `ModuleResult`s mapped from node results (status vocabulary preserved: `skipped` = pruned-completed). |
| `scanner/gui/module_runner.py` `ModuleRunner` | Delegates to `ExecutionService.run_workflow/run_security`; returns `execution_id` for existing job polling (`/gui/jobs/{id}` reads `ExecutionStore.execution_status`). |
| `tasks worker` CLI | Constructs scheduler/worker with `bootstrap()` registry (handlers exist now). |
| `schedule run/add/list` CLI | `ScheduleService`. |
| REPL / guide / console | Unchanged commands; `workflow status` and `tasks stats` now read the one execution store. |

### 9.3 REST + WebSocket

- `POST /api/executions` `{program_id, root, kind: workflow|security|planner, modules?, plan_id?, force?}` → `{execution_id}` (permission `scan:run`).
- `GET /api/executions/{id}`, `GET /api/executions?program_id=…`, `POST /api/executions/{id}/cancel`.
- `GET /api/programs/{id}/proposals`, `POST /api/proposals/{id}/decide` (approve mode; permission `scan:run`).
- GUI module-run endpoint gains the missing permission check
  (`canAccess` client mirror is not enforcement — backend check required).
- Wire the existing `WebSocketManager` (`scanner/gui/realtime.py`) into
  `gui_server.py`: mount `/ws`, on connect send execution snapshot, then stream
  §6 events. Frontend changes are limited to consuming per-node deltas instead
  of refetching whole subtabs on any message — full workspace redesign is the
  next roadmap phase, not this one.

### 9.4 CLI

New/changed groups are thin: `execution list|status|cancel|proposals|approve|reject`
delegating to `ExecutionService` (click group in `scanner/cli/operations.py`
style). `scan full`, `workflow run`, `assess` keep flags; `--execution-id` added
to status-style commands for scripting.

---

## 10. Settings (add to `scanner/core/config.py` `Settings` + `scanner/config.yaml`)

```yaml
settings:
  execution_kernel: true            # false = legacy sequential engine (one-release rollback)
  execution_max_parallel_network: 32
  execution_max_parallel_browser: 2
  execution_max_parallel_cpu: 4
  execution_lease_seconds: 120
  reasoning_mode: observe           # observe | approve | auto   (per-program override wins)
  reasoning_min_confidence: 0.7
  reasoning_daily_active_probe_budget: 0
  reasoning_max_cycle_nodes: 50
```

Per-program override: program `extra_data` keys `reasoning_mode`,
`reasoning_daily_active_probe_budget`. All new keys get pydantic bounds
(follow existing `Field` validator style in `config.py`) and SettingsScreen
exposure via the existing pydantic-derived form (`scanner/gui` settings API) —
no hand-written GUI fields.

---

## 11. Evidence-chain atomicity fix (lands with AEK, not after)

Parallel node writers would fork the chain at `evidence.py:116-118`
(`prev = get_chain_head()` … append is two ops). Fix in the same workstream:

1. Single-writer funnel in `ExecutionStore` (§3) serializes chain appends in
   single-node mode; Postgres mode uses `SELECT … FOR UPDATE` on the chain-head
   row inside the append transaction.
2. Add unique partial index on `EvidenceChain.position` (per program — also fixes
   the global-chain vs per-program-export mismatch: head is now per program).
3. Stop creating file-less unchained evidence in plugin ingest
   (`ops/plugins.py:157-183`): ingest writes the blob through `EvidenceStore.add`
   or records an explicit `unchained` flag excluded from `verify_chain` claims —
   no silent absence.

---

## 12. Implementation sequence (PR-sized steps, each green)

| # | PR | Contents | Exit criteria |
|---|---|---|---|
| 1 | **Schema catch-up** | Alembic additive migrations to v40 incl. AEK tables (§2); shim retained | upgrade v32 fixture DB → v40; downgrade smoke; `alembic upgrade head --sql` in CI |
| 2 | **Atomic stopgaps** | atomic `claim_job`; registry warning capture in `ops/plugins.py`; fail-closed manifest-signature note | race test for `claim_job`; no behaviour change otherwise |
| 3 | **ExecutionStore + tests** | §3, unit tests with templated DB | claim/complete/fail/reclaim tests green |
| 4 | **Registry + bootstrap** | §4; workflow/security/vuln/planner/crawl/report kinds | every `ModuleSpec` + security module resolvable; `tasks worker` has handlers (test asserts registry non-empty per kind) |
| 5 | **Compiler + PolicyGate (compile-time)** | §5, §7 gate in observe/record mode | blocked-node tests: unauthorized active node compiles `blocked` with reason |
| 6 | **Scheduler (in-process, SQLite)** | §6; `WorkflowEngine.run` adapter behind `execution_kernel` flag | parity harness (§13) passes sequential-vs-AEK on same fixture; kill-resume test |
| 7 | **GUI/CLI adapters + WS wiring** | §9.2–9.4; permission check on module-run | `test_gui_api.py`, `test_scope_enforcement.py` green; WS integration test |
| 8 | **ScheduleService** | §8; delete two of three schedulers (keep `infra/scheduler` shim one release) | schedule fires with payload intact (regression test for `tasks.py:184`) |
| 9 | **Reasoning bridge** | §7 approve/observe; `auto` last, budget-gated | gate test matrix: scope/auth/confidence/budget/mode each independently block; observe mode enqueues zero executions |
| 10 | **Multi-worker (Postgres)** | worker mode via `DistributedRunner` + registry; Redis completed or removed from deps/docs | two-worker claim race test; docs claim matches backend |
| 11 | **Retire legacy** | delete `security_legacy`, legacy `Job` writes, `_ensure_program_columns` shim | full suite green; release notes call out removals |

Order matters: 1–3 are foundations with zero user-visible change; 6 is the
behavioural cutover behind a flag with a parity harness; 9 (auto-execution) is
deliberately last among features because it depends on 5–8 being trustworthy.

---

## 13. Testing strategy

- **Parity harness (gate for PR 6/11):** run `scan full` fixture (recorded
  crawl/intel fixtures already in `tests/`) through legacy and AEK paths; assert
  identical findings set and evidence count; assert AEK wall-clock ≤ legacy.
- **Scheduler:** DAG order + cycle rejection (preserve `engine.py:80-81`
  behaviour), level parallelism bound per class, timeout, backoff sequence,
  cancel mid-run, kill-and-resume (terminate process between node completion and
  checkpoint; resume must not re-execute completed idempotency keys).
- **Gate matrix (must-pass, PR 5/9):** each PolicyGate rule independently blocks:
  out-of-scope target, missing authorization for active kind, confidence below
  θ, budget exhausted, observe mode. Blocked proposals carry reasons.
- **Claims/races:** concurrent `claim_ready_nodes` (SQLite serialized path and
  Postgres guarded UPDATE), evidence-chain append under parallel writers
  (no forks; `verify_chain` green).
- **Schedules:** payload fidelity, missed-firing skip (no burst), disable on
  repeated failure with alert record.
- **Markers hygiene:** new suites use `fast` (pure) / `db` (templated DB);
  add `pytest-timeout` to dev extras; remove `time.sleep`-based waits in touched
  test files where the scheduler's events can replace them.

---

## 14. Rollout & rollback

1. Ship behind `settings.execution_kernel=false` default **on** for new DBs,
   **off** for existing DBs discovered at upgrade (detected by schema < v40 at
   first boot → shadow mode: AEK compiles and records would-be nodes, legacy
   engine executes; one release of shadow data, then flip per install).
2. Rollback = set `execution_kernel: false`. Execution tables remain (additive);
   legacy `workflow_get/set` state was never deleted during the transition, so
   rollback resumes exactly where legacy left off.
3. Operators flip reasoning `observe → approve` per program after reviewing
   recorded proposals; `auto` requires additionally setting
   `reasoning_daily_active_probe_budget > 0` and a covering authorization.
   All mode changes are audit-logged.

---

## 15. Risks & mitigations

| Risk | Mitigation (where implemented) |
|---|---|
| Auto-execution probes beyond intent | Double gate (compile §5 + dispatch §7), observe-default, per-program budget, provenance `hypothesis_id` on every auto node, independent kill-switch setting |
| SQLite lock contention under parallelism | Serialized single-writer (§3), per-class bounds (§6), load gate in parity harness; Postgres documented for multi-worker |
| Migration failure on drifted real DBs | Additive-only, backup-before-migrate reusing updater machinery, downgrade path, fixture DBs from actual v32 schema in CI |
| Double execution after crash | Idempotency keys + atomic claim + lease reclaim (§3, §6); kill-resume test (§13) |
| Scope creep into graph/GUI redesign | §2 out-of-scope list is a phase gate: canonical graph and workspace redesign are follow-on roadmap items consuming AEK APIs |
| Evidence chain forks | §11 lands in the same workstream, before parallel writers are enabled in multi-worker mode |

---

## 16. Out of scope (follow-on roadmap, in order)

1. Canonical attack-surface graph unification (intel / attack-paths / app-understanding).
2. Traffic workbench: intercepting proxy, Repeater, Intruder — as AEK node kinds.
3. Full `db.py` decomposition by domain; evidence-system unification completion.
4. GUI assessment workspace (wizard, triage board, approval flows) over AEK APIs.
5. Playwright/browser pooling, sandboxed plugin SDK, CI gate tightening
   (blocking mypy, `slow` on PRs, signed-release enforcement).

---

## Appendix A. File-touch map

| File | Action |
|---|---|
| `scanner/core/db_models.py` | add `Execution`, `ExecutionNode`, `ActionProposal` |
| `scanner/core/db.py` | thin delegators; atomic `claim_job` stopgap |
| `scanner/core/execution_store.py` | **new** — §3 |
| `scanner/core/config.py`, `scanner/config.yaml` | §10 settings |
| `scanner/platform/execution/{registry,compiler,scheduler,schedules,bootstrap}.py` | **new package** — §4–§6, §8 |
| `scanner/platform/vuln/execution_bridge.py` | **new** — §7 PolicyGate (imports scope/auth, does not modify them) |
| `scanner/platform/vuln/{adaptive_reasoning,planner_execution,hypotheses}.py` | emit proposals / register step kinds |
| `scanner/workflow/engine.py` | adapter over compiler+scheduler; delete `security_legacy` in `workflows.py` at PR 11 |
| `scanner/security/engine.py` | register kinds; opt-in flags → `requires_authorized` |
| `scanner/platform/infra/{tasks,queue,scheduler,distributed_runner,worker}.py` | unify into scheduler/schedule service; complete or drop Redis |
| `scanner/gui/module_runner.py`, `scanner/gui_server.py`, `scanner/gui/realtime.py` | delegate to `ExecutionService`; mount `/ws`; run-endpoint permission check |
| `scanner/cli/operations.py`, `scanner/main.py` | `execution` group; worker/schedule wiring |
| `scanner/platform/vuln/evidence.py` | chain-append atomicity (§11) |
| `migrations/versions/` | catch-up to v40, then AEK tables |
| `tests/test_execution_*.py`, `tests/test_aek_parity.py`, `tests/test_policy_gate.py` | **new** (§13) |
| `gui/src/hooks/useApi.ts`, `gui/src/components/ModuleScreen.tsx` | consume execution events (delta refetch) |
| `docs/FEATURES.md`, `docs/ARCHITECTURE.md` | correct stale counts; document execution model + Postgres requirement |

## Appendix B. Definition of done

- [ ] One execution store; `workflow run`, GUI run, schedules, `tasks worker`,
      and reasoning proposals all create `Execution`s.
- [ ] Parallel DAG execution with leases/retries/timeouts/cancel; kill-resume safe.
- [ ] Reasoning bridge in `observe` default; `approve`/`auto` gated as §7.
- [ ] Alembic is the source of truth at v40; runtime column shim deleted.
- [ ] `security_legacy` and legacy `Job` queue deleted; parity harness green.
- [ ] Full test suite + `ruff` green; CI runs `slow` on PRs for AEK suites.

## Appendix C. Canonical asset/evidence graph (schema v41)

AEK records *what ran*; the canonical graph is the single merged view of
*what was found*. Legacy stores (domains/subdomains, targets, intel assets,
network assets/IPs/ports, web/crawl URLs, endpoints, findings, security
findings, and the `evidence` / `evidence_records` / `security_evidence`
stores) are projected into three tables — `graph_nodes`, `graph_edges`,
`graph_node_sources` — by `scanner/core/canonical_graph_store.py`
(`CanonicalGraphStore`). Nodes merge by normalized identity
(`(program_id, kind, key)`; hosts lowercased, URLs normalized, findings by
`host|title`), keep the max confidence/severity, union attributes, and retain
a provenance row per contributing legacy row (unique by
`(source_table, source_id)`, so sync is idempotent). Legacy tables are
never modified.

Sync triggers: AEK completion hook in `ExecutionService.run_execution`
(gated by `canonical_graph_sync`, default on; failures never fail the
execution) and manually via the `graph` CLI group
(`scanner main.py graph stats|list|show|neighbors|find|sync`, `--db`,
`--program`). Next stages: traffic workbench over `url` nodes/edges, then
the GUI workspace reading the graph instead of per-store queries.
