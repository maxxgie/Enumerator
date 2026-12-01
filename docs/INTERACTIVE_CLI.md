# Interactive Security Operations Console

## Entry point

```powershell
python -m scanner.main
```

With no arguments the CLI now starts the interactive console. Existing command
groups remain available unchanged, for example:

```powershell
python -m scanner.main scan full
python -m scanner.main network scan
python -m scanner.main email scan
python -m scanner.main asset list
python -m scanner.main findings list
python -m scanner.main reports list
```

## Engagement model

The first interactive action creates or selects an engagement. An engagement is
stored as:

- a program and scope rules in the existing database;
- an isolated workspace under `workspaces/<slug>/`;
- a generated config under `scanner/configs/<slug>.yaml`;
- a dedicated database at `workspaces/<slug>/scanner.db`;
- report and log directories under the workspace.

The generated config sets `scope.allow`, authorization roots, report paths,
audit paths, rate limits, concurrency, and crawler boundaries. Scope enforcement
and authorization checks remain fail-closed.

## Menu coverage

The console exposes the requested areas:

1. Engagement create/select
2. Reconnaissance
3. Web intelligence
4. Network intelligence
5. Email and domain intelligence
6. Attack surface intelligence
7. Subdomain takeover
8. Security checks
9. Reports and dashboard
10. Configuration
11. Database management
12. Worker/jobs
13. System health
14. Programs, targets & scope
15. Full assessment
16. Run workflow (guided)
17. Run history & resume

All actions call the existing engines and helpers; no scanning logic was
replaced.

## Operator workflow

The console now supports a guided operator flow on top of the existing
engines (additive only):

- **Discovery** — engagements are listed with a recent-engagement memory
  (`workspaces/.recent.json`); programs, targets, and scope rules can be
  browsed, added, removed, and paused/closed from menu 14.
- **Module catalog** — menu 16 shows the real workflow modules
  (`scanner.workflow.workflows.MODULES`) with dependencies and descriptions,
  plus presets (`quick`, `recon-only`, `web-app`, `full`) and a custom
  multi-select.
- **Full / partial runs** — selections run through the canonical
  `scanner.workflow.run_modules` engine with live Rich progress; dependency
  expansion runs automatically.
- **Run history & resume** — every run is persisted (`run:<id>` metadata) and
  can be listed, inspected, and resumed (only pending modules re-run) from
  menu 17.

## Changed files

- `scanner/cli/__init__.py` — package export.
- `scanner/cli/display.py` — Rich panels, tables, status, and progress helpers.
- `scanner/cli/prompts.py` — injectable prompts for interactive and test use.
- `scanner/cli/engagement.py` — engagement creation, config generation, selection.
- `scanner/cli/workflow.py` — actions backed by existing engines; guided
  `run_modules`, presets, history, and resume.
- `scanner/cli/catalog.py` — workflow module & preset catalog (real registries).
- `scanner/cli/runstore.py` — persistent run history and resume state.
- `scanner/cli/discovery.py` — engagement memory, program/target/scope browser.
- `scanner/cli/menu.py` — main menu, submenus, guided run, history, and full assessment loop.
- `scanner/main.py` — no-argument interactive launch; registered `asset`, `api`, `access`, `auth`, `vuln`, `validate`, and `browser` groups.
- `tests/test_interactive_cli.py` — engagement, menu, and compatibility tests.
- `tests/test_cli_operator.py` — catalog, run store, discovery, guided run, and menu tests.

## Verification

- `python -m compileall -q scanner tests`
- `python -m pytest -q` → all green (existing suite plus operator CLI tests)
- Existing `scan`, `network`, `email`, `asset`, `js`, `http`, `api`, `access`, `auth`, `vuln`, `validate`, and `browser` command groups still load.## Animated Activity System

Long-running operations render a smooth, module-specific ASCII mascot animation
with live statistics instead of an idle terminal.

- `scanner/cli/activity.py` — `Activity` context manager and mascot frames.
  Families: recon (radar), crawler (spider), dns (globe), security (shield),
  report (document), worker (bot), generic. Frames animate at ~8 fps.
- Live stats: current module, elapsed time (real monotonic clock), items
  processed, discoveries, findings, errors/retries. Every value is supplied by
  the caller from the running process (module results, worker counters, engine
  return values); nothing is fabricated.
- Auto start/stop: `display.activity(...)` wraps workflows (`run_modules`),
  the worker loop, crawler, recon, DNS, web/email/network intelligence, asset
  enrichment, takeover, scoring, and report/dashboard generation.
- Graceful degradation: on CI / non-TTY / `TERM=dumb` it prints plain
  start/finish lines with the same real stats and no escape codes. Force with
  `ENUMERATOR_ACTIVITY=0` (plain) or `=1` (animate on a TTY).
- `tests/test_activity.py` — 7 tests (family mapping, plain mode, real stats,
  zero defaults, animated thread lifecycle).

