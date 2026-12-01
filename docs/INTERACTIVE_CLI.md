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

## Animated Activity System (advanced)

Long-running operations render a smooth, module-specific ASCII mascot animation
inside a bordered panel with a flowing truecolor gradient, an eased progress
bar with ETA, a live throughput sparkline, and rolling statistics.

- `scanner/cli/activity.py` — `Activity` context manager, procedural per-family
  accents, gradient renderer, sparkline, ETA.
  Families: recon (radar sweep), crawler (oscillating legs), dns (orbiting dot),
  security (descending scan line), report (filling render bar), worker (job
  conveyor), generic (pulsing core). Animates at ~12 fps.
- Live stats: current module, elapsed time (real monotonic clock), items
  processed, discoveries, findings, errors/retries, plus real items/sec and ETA
  derived from the real rate. A throughput sparkline samples real item events.
  Nothing is fabricated.
- Auto start/stop: `display.activity(...)` wraps workflows (`run_modules`),
  the worker loop, crawler, recon, DNS, web/email/network intelligence, asset
  enrichment, takeover, scoring, and report/dashboard generation.
- Graceful degradation: on CI / non-TTY / `TERM=dumb` it prints plain
  start/finish lines with the same real stats and no escape codes. Force with
  `ENUMERATOR_ACTIVITY=0` (plain) or `=1` (animate on a TTY).
- `tests/test_activity.py` — 11 tests (family mapping, plain mode, real stats,
  zero defaults, thread lifecycle, panel/progress, ETA, truecolor gradient).

- Mascot: animated Snoo (Reddit alien) that blinks (open/half/closed) and bobs,
  shared across all modules, with a per-module tag line (recon, crawl, dns,
  security, report, worker, ...) for identity.
- Mascot: running Snoo (Reddit alien) — alternating legs, animated speed
  streaks, and a bob, shared across all modules, with a per-module tag line.
## Original Mascot: "Bit" the scanner bot

An original ASCII character (not based on any existing mascot) runs in place
while tasks execute, giving the impression it is searching/exploring/scanning.

- Smooth multi-frame loop (~12 fps) with moving legs, swinging arms, body bounce
  and head bob; fixed bordered panel (no scrolling), truecolor gradient.
- Per-operation behaviour: recon (searching), dns (looking around), crawl
  (curious), security (scanning visor), report (writing), completed (celebrates
  then disappears), failed (stops, confused, shows error, then disappears).
- Live stats (all real): current module, current task, progress (items/total),
  assets, urls, endpoints, findings, items, throughput, elapsed, ETA.
- `Activity.complete()` / `Activity.fail(error)` set the end state; the
  workflow calls them so runs celebrate or report failure.
- Plain no-ANSI fallback unchanged for CI/non-TTY (`ENUMERATOR_ACTIVITY=0|1`).
- `tests/test_activity.py` — 14 tests.
## Mascot "Bit" (original character)

A completely original, rounded, symmetrical scanner bot — large head, two
sensor antennae, two expressive eyes, a smile, compact body, small arms and
short legs. Not derived from any existing mascot.

- Ten states: idle, running, searching, crawling, scanning, thinking, success,
  warning, failure, celebration.
- Smooth multi-frame run (~12 fps): head bob, arm swing, leg cycle, body bounce,
  forward lean, antenna wiggle; fixed bordered panel, truecolor gradient.
- Module families pick a default state (recon/dns→searching, crawl→crawling,
  security→scanning, report→thinking, else running); override via
  `set_state`/`complete`/`fail`.
- Live real stats beside the mascot: module, task, progress, assets, urls,
  endpoints, findings, items, throughput, elapsed, ETA.
- Plain no-ANSI fallback for CI/non-TTY (`ENUMERATOR_ACTIVITY=0|1`).
- `tests/test_activity.py` — 15 tests.
## Active-work indicator (animation removed)

The animated mascot has been removed. Long-running operations now print a
simple, log-friendly marker so the terminal shows what is active:

- `>>>recon` when a module/task starts (and on each module switch)
- `<<<recon done` / `<<<recon ok` / `<<<recon failed: <error>` when it finishes

Statistics are still tracked from the real running process (module results,
worker counters, engine return values) and available to callers, but are not
rendered. `scanner/cli/activity.py`; `tests/test_activity.py` — 8 tests.

## Animated active-work indicator (current)

The mascot is gone. While a module/task runs, the `>` prefix animates in place
to show activity — `>recon` -> `>>recon` -> `>>>recon` — rewriting a single
line (no scrolling), then prints a `<<<` marker when it finishes:

- start: `>>>recon` (animated prefix cycles 1->2->3 `>` on a TTY)
- module switch: the live line updates to the new module automatically
- finish: `<<<recon done` / `<<<recon ok` / `<<<recon failed: <error>`

This applies to **every** module, not just recon: `scanner/cli/workflow.py`
wraps each module with `display.activity(...)` and calls `act.set_module(...)`
per module, so the animation runs for crawl, dns, web, email, network, asset,
takeover, score, etc.

Animation is in-place (`\r` + line) and only on a TTY; on non-TTY / CI it
degrades to a single static `>>>module` line. Disable with
`ENUMERATOR_ACTIVITY=0`; force on with `=1`. Statistics remain tracked but
unrendered. `scanner/cli/activity.py`; `tests/test_activity.py`.
