# 18 — Automation Workflow Engine

**Status:** additive. **Depends on:** 01-17, existing `platform/tasks.py`, `queue.py`, `workers.py`.
**Preserves:** manual CLI pipeline.

## 1. Purpose
Automated research pipelines: target added → discovery → tech → crawl → endpoints → analysis → findings. Workflow builder, schedules, queues, background workers.

## 2. Scope
In: workflow definitions, triggers, schedules, task graph, retries, notifications.
Out: arbitrary code execution.

## 3. Data model
- `workflows`: id, program_id, name, definition JSON, status.
- `workflow_runs`: id, workflow_id, status, started/finished, stats JSON.
- `workflow_steps`: run_id, step, status, attempts, output JSON.
- `schedules`: workflow_id, cron, enabled.

## 4. Interfaces
CLI: `workflow run/list/logs`, `workflow schedule add`.
API: `/api/workflows`.
Config: `workflow.max_parallel`, `workflow.retry`.

## 5. Workflow
Trigger (manual/schedule/event) → DAG steps → queue → workers → outputs stored → failure/retry → notification.

## 6. Step types
recon, assets, crawl, http, js, api, vuln, validate, report. Each step idempotent and resumable.

## 7. Evidence
Run manifest, step logs, output artifacts.

## 8. Security
RBAC; scope guard per step; secrets from env/encrypted store; audit.

## 9. Tests
Unit: DAG validation, retry, schedule. Integration: end-to-end workflow on mock target.

## 10. Acceptance
A workflow runs unattended and produces the same artifacts as manual steps.

## 11. Integration
All modules; notifications existing.

## 12. Non-goals
No user-supplied Python execution.
