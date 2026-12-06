# Session Handoff — Enumerator

> Purpose: survive a PC reset. After reinstalling the repo, read this file first
> to catch up on what was built, how to run/verify it, and what remains.
> Last updated: 2026-12-06.

## Objective
Transform the existing React/Vite desktop GUI into a complete, production-level
frontend for the already-complete Python scanner backend (full feature parity) —
a **task-oriented desktop app**, NOT a CLI launcher.

Hard rules:
- CLI (`scanner/main.py`) is the backend source of truth and must stay functional.
- GUI calls existing backend services directly; users never see CLI commands/argv.
- Do NOT duplicate business logic or create a second config store; reuse config,
  DB models, workflow engine, queue/worker.
- Passive recon only by default. Active/forced modules require explicit opt-in.

## Repo layout
- Root: `Enumerator/` (git repo, branch `main`, remote on GitHub).
- Frontend: `gui/` (React + Vite + TypeScript). Build output `gui/dist`.
- Backend: `scanner/` (Python). GUI server: `scanner/gui_server.py`.
- Tests: `tests/` (pytest). Plans/specs: `.kilo/plans/`.

## Run / build / verify (Windows, PowerShell)
- Run GUI (serves `gui/dist` + REST `/api` + WS `ws://<host>/ws`):
  `.\venv\Scripts\python.exe -m scanner.main gui --port 8090`
  (run venv python from repo root; fails from `gui/`. Port-independent.
  Backend changes require a server restart to load.)
- Rebuild frontend: `cd gui; npm ci --no-audit --no-fund; npm run build`
  (success = "✓ built in", EXIT=0).
- Tests (system `python` has pytest 9.x + pytest-asyncio + ruff; the venv does NOT):
  - Full: `python -m pytest tests -q` (~28 min, 484 tests).
  - Fast subset: `python -m pytest tests/test_gui_api.py tests/test_scope_enforcement.py -q` (~70s).
  - No pytest-timeout installed; use a generous shell timeout for full runs.
- Lint: `python -m ruff check <files>` (system python).
- PowerShell gotchas: `Set-Content -Encoding UTF8` adds a BOM (breaks `ast.parse`);
  strip via python `utf-8-sig` read + `utf-8` write. Inline `\w` in `python -c`
  gets mangled — write temp `.py` files instead. Set `$env:PYTHONPATH` to repo root
  and `$env:PYTHONIOENCODING='utf-8'` for scripts.

## Database facts
- DB file: `scanner.db` (schema_version 32; ~139 SQLAlchemy tables).
- `Database(path)` auto-creates schema in `__init__` via `Base.metadata.create_all`
  (db.py ~2040). There is NO `init_schema()` method.
- Key methods: `create_program(name, platform="private", ...)` (~2607);
  `add_scope_rule(pid, kind, target_type, value)` (~2748);
  `upsert_target(pid, value, type_="subdomain", owner, criticality, metadata)` (~3940,
  now validates domain/subdomain via `valid_hostname`).
- File-based SQLite now uses `NullPool` (connections close on return) so the DB
  file is not held open on Windows. `:memory:` keeps default pooling.
- `:memory:` DB gives each thread its own empty DB — use a temp FILE DB in
  diagnostics that run work in worker threads.
- Real programs in the user's DB: id=1 `crypto.com` (193 assets), id=2 `cypto`,
  id=3 `Nubank`. Always pass `activeProgramId` from the GUI.

## Architecture notes
- GUI progress is task-granular (`workspace.py:204` = completed/total tasks), so a
  single long module task looks "stuck" at a fixed %.
- `module_runner.execute` passes `force=True` to `run_modules`; `cfg_dict` =
  `Settings.model_dump()`; run/read pid fall back to `_default_program_id`.
- `create_app` (api.py) registers routes at root AND (via stacked decorators) under
  `/api` for programs + sso/providers; `_program_id` matches `^/api/programs/(\d+)`.
  The GUI mounts `api_app` under `/api` (gui_server.py ~1643).
- `MODULES` (workflows.py) is a LIST of `ModuleSpec(name, description, deps, runner)`;
  runner takes a `WorkflowContext` (engine.py:19).

## Completed (verified)
- Brief steps 1–12: module_runner, workspace registry, gui_server endpoints + dual-queue
  worker, db heartbeat, frontend live-data rewrites; Gaps 1–7 (program isolation,
  pause/stop, React-only GUI, auth, settings, dead-script removal, tests); Pipeline
  module + PipelineScreen; Schedule/Integrations/Evidence screens; active-exploit
  confirmation wiring; LogDock collapse.
- `Scope.rules` property added (scope.py) — recon no longer AttributeErrors.
- 5 event-loop/redirect bugs fixed (email_intel, domain_intel RDAP follow_redirects,
  recon_intel TLS SNI, network scanner, intelligence external) — all non-blocking now.
- Email workflow rewritten: apex-only by default, bounded parallel, cap, lower DNS
  timeout, per-domain error isolation; config knobs in `Settings` (`email_*`).
- Crawled-filename pollution fixed: new `scanner/core/hostname.py` (`valid_hostname`,
  `normalize_hostname`); chokepoint in `upsert_target`; guards at recon/intel/asset_intel
  ingestion callers; `workflows.py` deduped onto the shared validator. Deleted 9357 junk
  rows from program 3 (data change, not in git).
- Full test suite green: **484 passed** (was 18 failed). Fixes included: restored
  `Database.record_crawl_url`; `/api` route aliases; removed duplicate authed
  `/dashboard`; dashboard product header; NullPool for file SQLite.

## Next steps / open threads
- Re-run Email Intelligence (force) in the GUI on an authorized in-scope root and
  confirm infra/findings render in the Email module data view (the sandbox where the
  last checks ran had no outbound DNS, so apex lookups showed failed — not a code bug).
- Continue any remaining brief items if the user asks; otherwise the app is at parity.
- Broader `pytest tests` is the source of truth (484 green at handoff).

## Safety
- Refuse to scan real third-party targets without authorization (e.g. the Nubank
  program). Debugging tool logic on a COPY of the DB is fine; only test
  owned/authorized/lab targets (example.com, in-scope lab domains).

## Tooling / environment quirks recap
- venv python: no pytest/ruff. System python: pytest 9.x, pytest-asyncio, ruff.
- Temp diagnostics live under `%TEMP%\kilo\` (recon_diag2.py, email_*.py, verify_email.py,
  db_probe*.py, db_clean.py). `brief.txt` holds the original brief.