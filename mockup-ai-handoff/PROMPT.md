# Build the UI for "Takeover Scanner — Security Workstation"

You are continuing an existing product: a **subdomain-takeover / attack-surface scanning
workstation** that runs as an **installed desktop application** with a local web UI
(served at `http://127.0.0.1:8090`, never a public website). A complete static mockup of
its interface is attached. Your job is to implement that interface for real — same
structure, same navigation, same density and palette — wired to the application's data.

Read in this order:
1. `ui-spec.json` — the authoritative UI spec: navigation, every module, its sub-tabs,
   table columns, settings fields and interactions.
2. `mockups/index.html` — the visual reference; open any page to see the exact shell.
3. `mockups/_build_ui.py` — the generator that produced those pages. Read it when you
   need exact markup or want to see how a page is assembled. Do **not** ship it.

## Non-negotiables

- **Desktop application, not a website.** Fixed window chrome, dense 11–12px tables,
  square corners, no hero sections, no marketing layout, no rounded cards, no large type.
- **Keep every screen.** 37 module screens, plus login, first-run setup and three
  dialogs. Nothing may be dropped or merged away.
- **Three-level navigation.** Main tab (8 functional areas) → module (second tab row,
  only that area's modules) → the module's own result tabs. All levels are real,
  independent, and each level's selection must be linkable/bookmarkable.
- **Palette is fixed.** Burp-style orange `#FF6633` on dark chrome `#2E2E2E`, white
  panes on `#C8C8C8` borders, black `#1E1E1E` log dock with `#9AE6A0` text.
- **Sample data is fake.** Every value in the mockups (assets, hosts, findings, timestamps)
  is generated demo content. Replace it with real API data; never ship the literals.

## The window

Top to bottom, always present on every module screen:

1. **Title bar** — 32px. App glyph, name, breadcrumb `<main tab> › <module> · <program>`,
   meta line (version · local · `scanner.db` · user + role), window buttons.
2. **Menu bar** — 27px: Project, Target, Recon, Crawl, Scan, Analyze, Reports, Window, Help.
3. **Toolbar** — Start, Stop, Pause, Resume, Refresh, Export, Clear, History, then the
   module's primary action (e.g. *Run Takeover*); right side: scope / auth / rate chips,
   global search, Notifications, Settings, Logout.
4. **Main tab row** — 8 main tabs with module counts; active tab is orange.
5. **Module tab row** — the modules of the active main tab; active module is `#4A4A4A`
   with a 2px orange top inset.
6. **Workspace** — 238px target rail (program selector, scope tree with the selected host
   highlighted, quick links) + scrolling content area.
7. **Log dock** — 158px: Event log, Tasks, HTTP history, Errors, Audit tabs over a black
   console with green monospace lines.
8. **Status bar** — 23px: state, queue, workers, scope count, findings/open, module path,
   schema version, timestamp.

## Content area (order is fixed per module)

Page header (module name, one-line description, `tab <Nav>`, program + scope)
→ two panes side by side: **Configuration** and **Live status** (state, progress bar,
jobs running, queue position, task id, errors, completion)
→ metric strip (5 numbers)
→ optional charts (dashboard) / relationship graph (correlation modules)
→ **result tabs** with a toolbar (filter, clear, columns, export CSV, copy) and a dense
table whose columns are listed per sub-tab in `ui-spec.json`
→ **Details** (label/value list filled from the selected row) beside **Evidence**
→ **History** table.

## Settings

`System` main tab → Settings. Three sub-tabs: Configuration, Roles, Users.
Configuration has 10 sections and 79 fields whose keys, labels, types, options and
defaults are in `ui-spec.json` under `settings.sections`. These keys are real runtime
settings — bind them to the application's config model, validate on save, and show
pending changes with Save / Revert / Export YAML.

## Navigation map

| Main tab | Modules |
|---|---|
| Dashboard | Dashboard |
| Target | Target, Assets |
| Recon | Recon, Discovery, DNS, Technologies, Email Intelligence, Historical Data |
| Attack Surface | Attack Surface, Attack Paths, Web Crawler, APIs, GraphQL, Parameters, JavaScript, Network, Cloud, Storage |
| Security | Security Checks, Authentication, Authorization, Misconfiguration, Information Disclosure, Headers, TLS, CSP, CORS, Takeover |
| Findings | Findings, Evidence, Timeline, Reports |
| Automation | Workflows, Workers |
| System | Integrations, Settings |

## Interactions to implement

1. Main tab → module → result tab, each level switching independently and deep-linkable.
2. Live table filter with row counts; column chooser; CSV export; copy selection.
3. Row click selects the row and populates Details; keep selection across tab switches.
4. Appearance toggle that changes only pane surfaces (light/dark), leaving chrome dark.
5. Global search / Notifications / History as modal dialogs over the current screen.
6. Start / Stop / Pause / Resume driving real job state, reflected in Live status and the
   log dock (stream it, don't fake it).
7. Scope enforcement visible everywhere: the rail's scope tree and the toolbar chips
   must reflect the real program and scope rules.

## Definition of done

- All 8 main tabs, all 37 modules, and every sub-tab listed in `ui-spec.json` exist and
  render with their specified columns.
- No screen is reachable only by URL — every one is reachable through the two tab rows.
- Side-by-side comparison with `mockups/` at 1366×768 shows the same regions, order,
  spacing and colours; nothing scrolls horizontally at that width.
- No mock string ("Acme Corp", "203.0.113.x", "d.okafor") survives in production paths.
