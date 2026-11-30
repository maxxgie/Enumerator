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
14. Full assessment

All actions call the existing engines and helpers; no scanning logic was
replaced.

## Changed files

- `scanner/cli/__init__.py` — package export.
- `scanner/cli/display.py` — Rich panels, tables, and status helpers.
- `scanner/cli/prompts.py` — injectable prompts for interactive and test use.
- `scanner/cli/engagement.py` — engagement creation, config generation, selection.
- `scanner/cli/workflow.py` — actions backed by existing engines.
- `scanner/cli/menu.py` — main menu, submenus, and full assessment loop.
- `scanner/main.py` — no-argument interactive launch; registered `asset`, `api`, `access`, `auth`, `vuln`, `validate`, and `browser` groups.
- `tests/test_interactive_cli.py` — engagement, menu, and compatibility tests.

## Verification

- `python -m compileall -q scanner tests`
- `python -m pytest -q` → `313 passed`
- Existing `scan`, `network`, `email`, `asset`, `js`, `http`, `api`, `access`, `auth`, `vuln`, `validate`, and `browser` command groups still load.