# Enumerator / Takeover Scanner — GUI Refactor Specification

Status: normative implementation spec. **Every tab, subtab, button, dialog,
drawer, filter and table in this document must exist in the refactored GUI and
be wired to the endpoint listed for it.** Every backend HTTP/WebSocket route
in the coverage matrix (§11) must be reachable from the GUI. Anything marked
`NEW` requires the backend endpoint in §12 to be added first.

Sources of truth (verified against the working tree):

- `gui/src/data/navigation.ts` — 8 main tabs, 52 frontend modules, subtabs,
  columns, `primary_action`, `has_charts`, `has_graph`, metrics.
- `gui/src/App.tsx` — routing `/:mainTab?/:module?/:subtab?`, 17 dedicated
  screens, auth/project gates, toolbar action dispatch.
- `gui/src/components/` — 42 components (§14).
- `gui/src/hooks/useApi.ts` — frontend endpoint wrappers (`API_BASE = '/api'`).
- `scanner/gui/workspace.py` — 62 backend workspace modules served generically.
- `scanner/gui_server.py` — GUI FastAPI app mounted at `/api` (line 1788),
  serves `gui/dist`, SPA fallback.
- `scanner/platform/api/api.py` — platform FastAPI app, also mounted at `/api`.
- Route inventory: 281 routes (215 platform + 66 GUI server), §11.

---

## 1. Non-negotiable design constraints

The existing Burp-style theme is **preserved exactly**. No redesign, no new
palette, no new fonts. Implementation work is layout of controls inside the
existing shell, plus wiring.

### 1.1 Theme tokens (`gui/src/index.css`, `:root` + `body[data-theme="dark"]`)

| Token | Light | Dark override |
|---|---|---|
| `--burp` | `#FF6633` | (same) |
| `--burp-dk` | `#B34400` | (same) |
| `--burp-lite` | `#FFE4D6` | `#4A2A1C` |
| `--burp-tint` | `#FFF6F1` | `#3A241A` |
| `--chrome` | `#2E2E2E` | `#171717` |
| `--chrome-2` | `#3C3C3C` | `#212121` |
| `--chrome-3` | `#4A4A4A` | `#333333` |
| `--chrome-4` | `#5A5A5A` | `#3F3F3F` |
| `--ink` | `#1F1F1F` | `#EDEDED` |
| `--line` | `#C8C8C8` | `#4A4A4A` |
| `--line-soft` | `#DDDDDD` | `#3A3A3A` |
| `--panel` | `#FFFFFF` | `#232323` |
| `--soft` | `#F7F7F7` | `#1B1B1B` |
| `--side` | `#F2F2F2` | `#262626` |
| `--bar` | `#EFEFEF` | `#2C2C2C` |
| `--text` | `#242424` | `#DCDCDC` |
| `--muted` | `#6B6B6B` | `#9A9A9A` |
| `--row-alt` | `#FAFAFA` | `#262626` |
| `--code` | `#444444` | `#C9C9C9` |
| `--console` | `#1E1E1E` | (same) |
| `--console-fg` | `#9AE6A0` | (same) |
| `--ok` | `#2E7D32` | (same) |
| `--bad` | `#A11B1B` | (same) |
| `--shadow` | `0 8px 26px rgba(0,0,0,.45)` | (same) |

Body background `#2B2B2B`; font `12px/1.42 "Segoe UI", Tahoma, Verdana,
sans-serif`; links `var(--burp-dk)`; 12px scrollbars (thumb `#A8A8A8` /
dark `#565656` on `var(--bar)` track).

### 1.2 Shell metrics (must not change)

- Frame: margin `10px`, height `calc(100vh - 20px)`, min-height `680px`,
  1px `#101010` border, `var(--shadow)`.
- TitleBar: `32px`, gradient `#1F1F1F → #171717`, bottom border black.
- MenuBar: `27px`, `var(--chrome-2)`, hover = `--burp` fill white text.
- Main tabs row (when rendered): ~`30px`; module tabs ~`26px`.
- Rail: `238px` wide (`var(--side)`).
- LogDock: `158px` tall, console tokens.
- StatusBar: `23px`, `var(--chrome-2)`.

### 1.3 State & behavior rules (all screens)

- **Loading:** table area shows `Loading...` (existing `DataTable` text).
- **Empty:** backend `empty` string is shown verbatim; never invent rows.
  Unreachable backend ⇒ `live:false`, error banner with the fetch error
  (existing `useApi` contract — keep it).
- **Error:** toast via `notifyStore` (`error` type) + inline banner.
- **Permission denied:** tabs/buttons render disabled with
  `Your role cannot access this …` title; direct URL navigation renders
  `AccessDenied` (§3.4). Never hide the tab (disabled, not removed).
- **Mutations:** every Run/Save/Create/Delete/Revoke/Transition button shows
  a busy state, disables during flight, toasts the result, then refetches
  the active subtab (`refreshKey` bump or `loadData`).
- **Background jobs:** module runs returning `{status:'ok', background:true,
  job_id}` poll `GET /api/gui/jobs/{job_id}` every 2s up to 150×, toast on
  terminal state (`completed|done|failed|dead|cancelled`), matching the
  existing `pollJob` in `ModuleScreen`.
- **Live refresh:** any `/api/ws` message whose type is not `connected`/`pong`
  refetches the active subtab (existing `ModuleScreen` behavior). LogDock
  consumes `log` / `log_batch` only (§10).
- **Pagination:** server-side via `limit`/`offset` query params where the
  endpoint supports them; `PAGE_SIZE = 25`. The generic screen must pass
  `limit`/`offset` to `GET /api/modules/{id}/subtabs/{sub}` instead of
  slicing a full result client-side (fix, §13 Phase 2).
- **Row selection:** click row → selected highlight + detail drawer (§4.3).
- **URLs are bookmarkable:** `/:mainTab/:module/:subtab`, every level.
- **Theme:** `light|dark` in Zustand (`appStore`), persisted to
  `localStorage.theme`, applied as `body[data-theme]`. Toggle = Rail
  checkbox (§3.6). No other theme switching UI.

---

## 2. Routing, stores, permissions

### 2.1 Routes

`App.tsx` parses `/:mainTab?/:module?/:subtab?`. Defaults: tab `overview`,
module = first module of tab, subtab = first subtab. Navigation targets:
MenuBar/MainTabs (tab, lands on first module), ModuleTabs (module),
SubTabs (subtab, updates URL), Rail quick links (`tab:module`), GlobalSearch
(any screen/action), Toolbar Settings (`logout|search|notifications` custom
events), design-system links inside screens (e.g. Findings → Evidence).

Dedicated screens (override generic `ModuleScreen` in `App.tsx`):
`settings, pipeline, reports, tasks, schedule, integrations, apikeys,
analytics, fingerprints, validate, quality, claims, kb, detection, workers,
attackpath, evidence`. `users` is special-cased inside `ModuleScreen`.
Everything else uses the generic engine (§4) driven by
`GET /api/modules/{id}/config` + `GET /api/modules/{id}/subtabs/{sub}`.

### 2.2 Stores

- `appStore` (Zustand + persist): `user {name, role} | null`,
  `theme 'light'|'dark'`, `activeProgramId`, `activeProgramName`,
  setters `setUser/setTheme/setActiveProgram`.
- `notifyStore`: `toasts` (max 4, FIFO slice), `notify(type,title,message)`
  with types `info|success|warning|error`. Toasts render bottom-right;
  `Notifications` panel lists the same feed with **Mark all read** and the
  empty state `No notifications`.

### 2.3 Permissions (`gui/src/auth/permissions.ts`, mirrors backend ROLES)

| Role | Grants |
|---|---|
| `admin` | `*` |
| `operator` | `scan:run`, `scan:read`, `report:read` |
| `viewer` | `scan:read`, `report:read` |

Resolution order: subtab override > module override > tab override > default
`scan:read`.

| Scope | Permission |
|---|---|
| Tab `system` | `config:write` |
| Modules `apikeys`, `settings`, `integrations`, `users` | `config:write` |
| Subtab `reports/reports` | `report:read` |
| Everything else | `scan:read` |

Refactor additions (keep the same mechanism, extend `SUBTAB_PERMISSIONS` /
`MODULE_PERMISSIONS`): NEW Audit module → `config:write`; NEW Intelligence
module → `scan:read` (run actions inside still need `scan:run`, checked by
the run button); Legal Holds actions → `config:write`; run/create buttons on
every module additionally require `scan:run` (disabled with title
`Your role cannot run scans`). Server remains authoritative.

### 2.4 Gates (in order, in `App.tsx`)

1. No user → `LoginDialog` with context `Sign in to continue to this tab or subtab.`
2. User lacks permission → `AccessDenied` (location breadcrumb, required
   permission label, your role, **Sign in as a different user** button).
3. No/invalid active program → `ProjectSelect` page (full-screen, §3.5).
   After login the project picker is forced (`handleLogin`).

---

## 3. Global chrome — every control

### 3.1 TitleBar (32px)

| Element | Content / action | Endpoint |
|---|---|---|
| Glyph | `TS` badge (decorative) | — |
| Name | `Takeover Scanner` | — |
| Breadcrumb | `{mainTabLabel} › {moduleLabel} · {version}`; version **must** come from `GET /api/version` (fix: currently hard-coded `0.5.0` in `App.tsx`) | `GET /api/version` |
| Meta | `local · {dbName} · {userName} ({userRole})`; dbName from `GET /api/health` (fix: currently hard-coded `scanner.db`) | `GET /api/health`, user from store (`GET /api/gui/me`) |
| Window buttons | `−` Minimise, `□` Maximise, `×` Close (decorative spans today; keep decorative in browser build, wire only if packaged desktop) | — |

### 3.2 MenuBar (27px) — primary main-tab bar

One button per main tab, in navigation order: **Dashboard, Target, Recon,
Attack Surface, Security, Findings, Automation, System**. Active tab =
`var(--burp)` fill. Tabs the role cannot access render disabled at 0.4
opacity with title `Your role cannot access this section`. Right side:
`Ctrl`+`K` kbd hint `Command palette`. Clicking a tab navigates to
`/{tab}/{firstModule}`.

`MainTabs.tsx` (tablist variant with module-count badge) is an alternate
rendering of the same control, currently unused by `App.tsx`. Refactor:
delete it or use it; do not ship both. If kept, badge = module count.

### 3.3 Toolbar

Left group — common actions (each a button, `Start` is `.primary`):

| Button | Behavior | Endpoint |
|---|---|---|
| Start | Runs the current module's `primary_action` (or `meta.start.label`); no runnable action ⇒ warning toast | `POST /api/modules/{moduleId}/run` |
| Stop | Cancel queued jobs | `POST /api/gui/queue/cancel` |
| Pause | Pause queue | `POST /api/gui/queue/pause` |
| Resume | Resume queue | `POST /api/gui/queue/resume` |
| Refresh | Bump `refreshKey`, toast `Reloaded module data` | refetch current module meta+subtab |
| Export | Download `program-{id}-export.json` (blob) | `GET /api/gui/programs/{id}/export` |
| Clear | Dispatch `clear-logs`, toast | local (LogDock) |
| History | Open `HistoryDialog` (§3.7) | `GET /api/gui/programs/{id}/history` (inside dialog) |
| `{primary_action}` | Module-specific run, shown after a separator when the module has one (e.g. `Run Recon`, `Generate Report`) | `POST /api/modules/{moduleId}/run` |

Project chip: `Project:` label + `<select>` of programs (value =
`activeProgramId`, placeholder option `No project`) + **New Project** ghost
button (opens project picker / create form). Endpoints: list
`GET /api/gui/programs`, create `POST /api/gui/programs`.

Static chips (fix: wire real values): `Auth:` chip shows the current user +
role from `GET /api/gui/me` (today hard-coded `None`); `Rate:` chip shows
`{rate_limit} req/s` from `GET /api/gui/config` `settings.rate_limit`
(today hard-coded `10 req/s`).

Right group: search `<input type=search>` (placeholder
`Global search (Ctrl+K)...`, Enter ⇒ search) + **Search** button, then ghost
buttons **Notifications**, **Settings** (navigate `/system/settings`),
**Logout** (`POST /api/gui/logout`, clear store + `localStorage.user`).

### 3.4 Auth screens

**LoginDialog** (`Authentication required` header, context title/subtitle =
target location):

- Fields: Username (placeholder `admin`), Email (`admin@localhost`),
  Password (`••••••••`), optional TOTP code (sent only when filled).
- **Sign in** → `POST /api/gui/login {username,password,totp?}`; on success
  set user + force project picker. Error text rendered inline.
- **First-run setup** link → `SetupDialog`.
- Footer `Takeover Scanner v{version}` (from `GET /api/version`).
- Platform compat: `POST /api/login` exists but the GUI login endpoint is
  authoritative.

**SetupDialog** (4 steps, `Back`/`Next`/`Finish`, max-width 640px):
1. Welcome — `Configure your Takeover Scanner workstation.`
2. Database — `Database Path` input (default `./scanner.db`).
3. Scope — `Initial Scope (root domain)` input (default `example.com`).
4. Complete — `Setup Complete`, `Your workstation is ready…`
**Finish** must call `POST /api/gui/setup` (create first admin + initial
program/scope) — today it only writes `localStorage`. Keep the localStorage
flags (`setupComplete`, `dbPath`, `initialScope`) as cache only.

**AccessDenied**: `Access Restricted`, `Forbidden`, location, `Your role`,
required-permission label (`permissionLabel`), **Sign in as a different
user** → logout + back to LoginDialog.

### 3.5 ProjectSelect / ProjectDialog / ScopeEditor

**ProjectSelect** (full page when no program active): heading
`Select a project`, list `Your projects` (rows: name, platform, status;
click = choose ⇒ `POST` none, sets `activeProgramId`, navigate
`/overview/dashboard`), per-row **Delete** (`DELETE /api/gui/programs/{id}`,
confirm), create form below: `Project name`, `Platform` select
(`Private`/`Public`/`Internal`), `URL`, `In-scope domains` (one per line or
comma-separated), `Out-of-scope domains`, **Create a new project** button
(`POST /api/gui/programs` then auto-add scope rules via
`POST /api/gui/programs/{id}/scope` per domain), **Back to workspace** when a
program was previously active.

**ProjectDialog** (modal variant, same fields): `New Project`,
`Create a project for this hunt`, placeholders `Acme Bug Bounty`,
`https://acme.com`, `acme.com\n*.acme.com`, **Cancel** / create.

**ScopeEditor** (panel, 227 lines): `Scope Management`, project `<select>`
(`No projects` empty state), table columns `Value | Type | Target Type |
Source | Selected` with row **Remove** (`DELETE /api/gui/programs/{id}/scope/{rule_id}`),
`Add Scope Domain / Target` form (`Value`, `Type`, `Target Type`, `Source`)
+ **Add** (`POST /api/gui/programs/{id}/scope`), quick-create project row
(`Name`, `Platform`, `URL`, **Create Project**). Data:
`GET /api/gui/programs/{id}/scope` (fallback `GET /api/modules/target/subtabs/scope?program_id=`).

### 3.6 Rail (238px, left)

- `Program` header with active program name (or `No project`).
- `Scope` tree: program name (lvl0), `{n} scope rule(s)` (lvl1) from
  `GET /api/modules/target/subtabs/scope?program_id={id}` row count.
- `Quick Links` (6 links, icon + label + module slug):
  `🎯 Target → target:target`, `📋 Scope → target:assets`,
  `⚙️ Active Jobs → overview:dashboard`, `🔍 Findings → findings:findings`,
  `📊 Reports → findings:reports`, `⚙️ Settings → system:settings`.
- Footer: **Dark mode** checkbox (theme toggle) + **Screen Index** link
  (`F1` hint; must open GlobalSearch — implement the `F1` handler in
  addition to Ctrl/Cmd+K; today only the label exists).

### 3.7 LogDock (158px) and StatusBar (23px)

**LogDock**: header `Event log`, WS status dot + text
(`WebSocket connected|disconnected`), **Clear logs** button (title
`Clear logs`, also listens for `clear-logs` event), collapse/restore toggle
(titles `Collapse event log` / `Restore event log`, collapsed height shows
`Event log dock (collapsed)`). Body: last 500 log lines from `/api/ws`
(`log`, `log_batch`), empty text `No activity yet.` Job state words
(`running`, `queued`) may appear as line prefixes.

**StatusBar**: state dot (`.busy` while running) + capitalised state
(`Idle|Running|Paused|Done`), `Queue: {n}`, `Workers: {n}`, `Scope: {n}`,
`Findings: {n} open`, module path (grow), `Schema: v{n}`, local clock.
Values from dashboard module cards (`Queued`, `Workers`, `Open`) via
`GET /api/modules/dashboard/config?program_id=`; schema version **must**
come from `GET /api/health` (fix: currently hard-coded `32`; DB schema is
`37` in `scanner/core/db.py`). Clicking Queue/Workers jumps to
`automation/tasks`; Findings jumps to `findings/findings` (new nav wiring).

### 3.8 GlobalSearch (Ctrl/Cmd+K, F1)

Modal palette: input `Search modules, screens, actions... (⌘K)`, opens on
`Ctrl+K`/`Cmd+K`/`F1`/`open-search` event, closes on `Escape` / backdrop
click. Items: all 52+ modules (label + tab breadcrumb), all dedicated
screens, and global actions (Start/Pause/Resume/Stop/Refresh/Export/History,
New Project, Settings, Logout). Arrow keys + Enter navigate/run; mouse click
same. Filtering is case-insensitive substring over label, id, tab.

### 3.9 Notifications & Toasts

Bell **Notifications** toolbar button opens panel: list of notices,
**Mark all read**, empty state `No notifications`. Toasts (bottom-right,
max 4): icon/colored by type, title + message, auto-dismiss. Job completion
and action results (§1.3) appear here. Source events: WS `log_batch` errors,
action results, queue control results.

### 3.10 HistoryDialog

Modal: program history timeline (`GET /api/gui/programs/{id}/history`),
empty text `No history for this project yet.`, close button. Opened from
Toolbar **History**.

### 3.11 ModuleTabs / SubTabs (generic engine chrome)

`ModuleTabs`: row of module buttons for the active main tab (hidden when
≤1 module), disabled-with-title per permission. `SubTabs`: row of subtab
buttons for the active module; selecting navigates
`/{tab}/{module}/{subtab}` and refetches.

---

## 4. Generic module engine (the default screen)

Most modules render through `ModuleScreen`. This section defines that
engine once; §6–§9 then list only per-module deltas (subtabs, columns,
actions, dedicated endpoints).

### 4.1 Layout (top → bottom)

1. `PageHeader`: module label (h1), description, plus `ModuleTabs` row
   above the content area (existing placement in `ModuleScreen`).
2. `Metrics` cards row (from `meta.cards`: label/value pairs) — only when
   the backend returns cards (dashboard today).
3. Action bar: primary run button (label = `meta.start.label` else
   `primary_action`), **Refresh** button, and module-specific controls
   (§4.4). Run may instead be per-subtab (recon mode buttons).
4. `SubTabs` row.
5. `DataTable` (columns = backend `columns` if present else
   `navigation.ts` columns for that subtab).
6. Detail drawer (§4.3) when a row is selected.
7. `AuthorizationPanel` for recon-family modules (§4.4).

### 4.2 Data flow

- Meta: `GET /api/modules/{moduleId}/config?program_id={id}` → `{start,
  subtabs[], cards[], status, history, config}`. Backend subtab list wins;
  `navigation.ts` supplies labels/columns for known ids.
- Rows: `GET /api/modules/{moduleId}/subtabs/{subtabId}?program_id={id}&limit=25&offset=0`
  → `{data|rows, columns, empty, meta{error}}`. Response may be a bare
  array (handled by `useApi`).
- Run: `POST /api/modules/{moduleId}/run {action, program_id, ...extra}` →
  `{status:'ok'|'unsupported'|'error', background?, job_id?, error?}`.
- Job poll: `GET /api/gui/jobs/{job_id}` (see §1.3).
- Unknown module id ⇒ `Module not found: {moduleId}` panel (keep).

### 4.3 Row detail drawer

Clicking a row marks it selected and opens a right-side drawer:

- Header: row title (first column value), close button.
- `Details` panel: every key/value of the row, long values in `<code>`,
  hashes/ids in `<code>`, objects JSON-stringified (existing `renderCell`
  rules), null ⇒ `(empty)` muted.
- `Evidence` panel: evidence linked to the row where an endpoint exists
  (findings/assets/security modules; §6–§9 say which), **Refresh** button,
  empty text `No evidence`, placeholder `Select a row to view its evidence`
  when nothing is selected.
- Row actions (per module, §6–§9): e.g. finding **Transition…**, asset
  **History**, **Relations**, **Enrich**.

### 4.4 Standard controls every generic screen must have

- **Run** button (label from §4.1), disabled without `scan:run`.
- **Refresh** button (refetch meta + rows).
- Grid toolbar above the table (refactor addition, §13 Phase 2):
  text filter (filters loaded page client-side; server `q` where supported),
  column-chooser (toggle column visibility, persisted per module in
  `localStorage`), **Export CSV** (current page), pager `Prev/Next` +
  `Page {n}` + total when backend reports it.
- **AuthorizationPanel** (recon, discovery, dns, technologies, email,
  historical, attack-surface, crawler, api, graphql, parameters,
  javascript): text `Active-scan authorization`, host input
  (placeholder `example.com`), **Authorize** / **Revoke**. Active/full
  recon runs are blocked with a warning toast until the root is authorized.
  State lives in-memory per session (existing `authorized` state); also
  reflect backend `authorization` config section when present.
- Recon mode selector (recon module): `Passive | Active | Full` segmented
  control; Active/Full require authorization (above). Run buttons:
  **Run Recon**, **Run Active Discovery**, **Run DNS**, **Run Technologies**.

### 4.5 Generic-module pattern

Every module listed as "generic" in §6–§9 has: subtabs with the columns
shown, primary action button (§4.1), table, drawer. Dedicated screens
(§5) replace this entirely. `users` module renders `UsersScreen` inside the
generic shell.

---

## 5. Dedicated screens — every control

### 5.1 AnalyticsScreen (`overview/analytics`) — charts

- Header `Analytics`, panel `Summary`, panel `Trend`.
- Controls: metric text input (placeholder `metric name (e.g. findings)`),
  date range inputs (start/end), **Get Trend** button.
- Chart: line/bar series of the metric over time (from response points);
  empty ⇒ `No data available`.
- Endpoint: `GET /api/gui/analytics?program_id=&metric=&start=&end=`.
- Platform parity: `GET /api/analytics?program_id=&start=&end=&metric=&format=&aggregate=`
  (format/aggregate exposed as **Format** select JSON/CSV and
  **Aggregate** checkbox; CSV = download). Mark the duplicate bare
  `GET /api/analytics` handler deprecated in UI (single wiring, §11 note).

### 5.2 PipelineScreen (`overview/pipeline`)

- Header `Pipeline`, description `End-to-end bug-finding workflow,
  executed sequentially on the task queue.`
- **Run Full Pipeline** primary button → `POST /api/gui/workflow/run
  {program_id}` (platform `POST /api/workflows/run` equivalent — wire GUI
  endpoint, keep platform as fallback documentation).
- **Refresh** button → `GET /api/gui/queue` + module meta.
- Stage table columns: `Module | Capability | Mode` (+ status/progress
  added by refactor from job state `GET /api/gui/jobs/{id}`).
- Progress: per-stage spinner while its job runs; terminal states colored
  (`--ok`/`--bad`).

### 5.3 ReportsScreen (`findings/reports`) — `report:read` required

- Section `Generate Report`: report-kind select (`Type`), program is the
  active program, **Generate Report** button →
  `POST /api/gui/reports/generate {program_id, kind}`; result toast +
  list refresh. Kinds exposed: the 7 platform formats
  (JSON/CSV/Markdown/HTML/XML/SARIF/PDF) mapped from existing builders.
- **Bugcrowd generator** panel (refactor completion): program select,
  **Generate Bugcrowd** → `GET /api/reports/bugcrowd?program_id=&limit=&offset=`
  renders the VRT-style table; **Copy** per row.
- Tables: `Generated Reports` (from `GET /api/gui/reports`), `Finding
  Reports` and `Scan Reports` (from `GET /api/reports?finding_id=` /
  `limit&offset`). Columns per §9.
- **Download** per generated report (NEW endpoint §12: report file stream);
  today generation returns a path — GUI must not expose server paths.

### 5.4 TasksScreen (`automation/tasks`)

- Header `Tasks`. Panels: `Queue Controls`, `Jobs`, `Workers`.
- Buttons: **Pause**, **Resume**, **Cancel Queued** →
  `POST /api/gui/queue/{pause|resume|cancel}`.
- Jobs table: id, name/task, status, queue, created; row click → drawer
  with `GET /api/gui/jobs/{id}` detail + **Cancel** (queue cancel) where
  cancellable. Data: `GET /api/gui/queue`; platform parity
  `GET /api/queue/jobs?status=&limit=&offset=`, `GET /api/queue/stats`,
  `GET /api/queue/workers`.
- Scans subtab (refactor completion): recent scans from
  `GET /api/scans?domain_id=&program_id=&limit=&offset=` + **New Scan**
  (`POST /api/scans`) with type/root form.

### 5.5 ScheduleScreen (`automation/schedule`)

- Form `New Schedule`: `Name` (placeholder `nightly-recon`), `Cron`
  (placeholder `0 2 * * *`), `Task` select (placeholder `recon`),
  `Next run` datetime (placeholder `2027-01-01T02:00:00Z`),
  **Create Schedule** → `POST /api/gui/schedule`.
- **Run Due Now** → `POST /api/gui/schedule/run`.
- Table `Schedules`: `ID | Name | Cron | Task | Next Run | Enabled`;
  row actions: Run now, Enable/Disable toggle, Delete (enable/delete need
  NEW endpoints §12; until then render disabled with title
  `Endpoint not yet available` — do not fake-toggle client-side).
- **Runs history** subtab: `GET /api/schedule/runs?limit=&offset=`.

### 5.6 IntegrationsScreen (`system/integrations`) — `config:write`

- Form `Add / Update Integration`: `Name` (placeholder `slack-alerts`),
  `Type` select (`webhook`, `slack`, …), URL/config input (placeholder
  `https://hooks.example.com/...`), **Save Integration** →
  `POST /api/gui/integrations`.
- Table `Configured Integrations`: `ID | Name | Type | Status`;
  row **Test** (NEW endpoint §12 sends a test ping), **Delete** (NEW).
- Config view: `GET /api/integrations/config` rendered read-only below
  (effective merged config) + `GET /api/integrations` platform list as the
  fallback source when the GUI list is empty.
- SSO subsection: providers from `GET /api/sso/providers` (=`GET /api/api/sso/providers`),
  each row: name, issuer, **Copy** authorize URL. Webhook receiver status
  card: `POST /api/webhook` is server-to-server only — UI shows the
  configured webhook URL + last-delivery status from integrations data,
  no fake listener.

### 5.7 ApiKeysScreen (`system/apikeys`) — `config:write`

- Form `Issue New Key`: `Username` (placeholder `admin`), scopes input
  (comma list), expiry datetime (placeholder `2027-01-01T00:00:00Z`),
  **Generate Key** → `POST /api/gui/apikeys/generate`; success shows the
  one-time secret in a copyable read-only field with warning text.
- Table `Existing Keys` (`GET /api/gui/apikeys`): prefix, username, scopes,
  created, expires, **Revoke** per row → `POST /api/gui/apikeys/revoke
  {key_prefix}` (confirm dialog).

### 5.8 UsersScreen (`system/users`, inside ModuleScreen) — `config:write`

- Table `Accounts` (`GET /api/gui/users`): `Username | Email | Role |
  Status | Created | Actions`. Row actions: **Reset PW** (inline new
  password field, placeholder `new password` →
  `PATCH /api/gui/users/{id} {password}`), role `<select>`
  (`admin|operator|viewer` → `PATCH {role}`), active toggle
  (`PATCH {active}`), **Delete** (`DELETE /api/gui/users/{id}`, confirm,
  cannot delete self/last admin).
- Create form: `Username` (`jdoe`), `Email` (`jdoe@example.com`),
  `New Password` (`initial password`), `Role` select + **Role reference**
  help text: admin = full access; operator = `Run scans and read
  results/reports.`; viewer = `Read-only access to scans and reports.`
  **Create** → `POST /api/gui/users`.
- **Refresh** button refetches the list.

### 5.9 FingerprintsScreen (`recon/fingerprints`)

- Filter bar: asset input (placeholder `asset value (optional)`),
  **Filter**, **Clear**. Endpoint `GET /api/gui/fingerprints?program_id=&asset=`.
- Panels/tables: `Service Fingerprints`, `Favicon Fingerprints`
  (favicon parity: `GET /api/web/favicons?program_id=&asset=`).

### 5.10 ValidateScreen (`security/validate`)

- Header `Validation`. Candidates table (`GET /api/gui/validate?program_id=&status=`,
  platform parity `GET /api/validate?program_id=&status=`): candidate id,
  class, status, confidence, asset/location. Row **Run** →
  `POST /api/gui/validate/run {program_id, candidate_id}`; row result shown
  inline (confirmed/rejected + evidence link to Findings). Platform
  `POST /api/validate` (body) documented as equivalent.
- Status filter select (all/pending/confirmed/rejected).

### 5.11 QualityScreen (`security/quality`)

- Header `Quality`, `Accuracy / False-Positive Controls`, `Summary` panel,
  `Issues` table: `GET /api/gui/quality?program_id=` (platform
  `GET /api/quality?program_id=`).
- Dashboard accuracy widget reuses `GET /api/gui/accuracy?program_id=`
  (false-positive rate card) — also shown on Overview › Dashboard.
- **Legal Hold** button per issue row → `POST /api/quality/hold` (body)
  with confirm; holds list/release need NEW endpoints (§12) — panel
  `Legal Holds` renders them once available (GET holds), empty until then.

### 5.12 ClaimsScreen (`security/claims`)

- Form `New Claim`: `host` input (placeholder `host (e.g. stale.example.com)`),
  `service (optional)`, **Create** → `POST /api/gui/claims/init`.
- Verify row/form: token input, **Verify** → `POST /api/gui/claims/verify`.
- Table `Existing Claims` (`GET /api/gui/claims`): host, service, token,
  status, created.

### 5.13 KbScreen (`findings/kb`)

- Search input (placeholder `search entries…`), `Kind` select
  (`evidence|finding|note|tech|…`), **Clear** filters.
- Form `Add Entry`: `Title`, `Kind` select, `Body` textarea, tags input,
  **Add Entry** → `POST /api/gui/kb {program_id?,kind,title,body,tags}`.
- Table `Entries` (`GET /api/gui/kb?program_id=&kind=&tag=&q=`, platform
  parity `GET /api/kb`): title, kind, tags, created. Row click → drawer
  with full body. Edit/Delete need NEW endpoints (§12).

### 5.14 DetectionScreen (`security/detection`)

- Run panel `Run Engine`: `Engine` select, `Kind` select, `Classes`
  multi-input, `Limit` number, `Authorized` checkbox (required true for
  active engines — same gate as §4.4), location input (placeholder
  `url or param location`), JWT/token input (placeholder `eyJ…`),
  profile/identity inputs, **Run Engine** → `POST /api/gui/detect/run
  {engine,program_id,kind,authorized,limit,classes,location,param,token,discover,profile_names,identities,scenario}`.
- **Run Full Workflow** → platform workflow run (§5.2 endpoint) for the
  detection workflow.
- Tables: `Findings` (`GET /api/gui/detect/findings?program_id=&severity=&status=`),
  `Vulnerability Candidates` — also `GET /api/gui/detect/candidates?program_id=&vuln_class=`
  and platform `GET /api/vuln/candidates?program_id=&vuln_class=&status=`,
  **Run Vuln Scan** → `POST /api/vuln/scan`. Row actions: **Validate**
  (jump to ValidateScreen with candidate preselected), **Promote**
  (`POST /api/findings/promote`).

### 5.15 WorkersScreen (`automation/workers`)

- Header `Workers`, table `Worker Nodes`: `ID | Name | Status | Jobs |
  Capacity` (+ heartbeat from `GET /api/gui/queue` or
  `GET /api/queue/workers`). **Refresh** button. Read-only (no fake
  controls) until a worker-admin endpoint exists.

### 5.16 AttackPathScreen (`security/attackpath`) — graph

- Header `Attack Paths`. Left: `Ranked Paths` table (`ID | Source |
  Target | Severity | Score`; `GET /api/gui/attackpath?program_id=&limit=`).
- Right/main: graph canvas (nodes/edges) of the selected path:
  node shapes by type (asset/finding/service), edge labels = relation,
  click node → drawer with linked findings (`GET /api/intelligence/graph/detailed`
  for neighborhood). `Nodes` count shown. Layout: client-side force/dagre
  from returned arrays; no layout endpoint needed.
- Surface module `attack-paths` (§7) renders the same screen in generic
  shell — refactor: both routes render this component (keep both URLs).

### 5.17 EvidenceScreen (`findings/evidence` and `system/evidence`)

One component, two routes (`moduleId === 'evidence'` wins regardless of tab).

- Panels: `Evidence Quality` (integrity summary: counts by kind, broken/
  missing links), `Integrity` (chain verification status) from
  `GET /api/gui/evidence?program_id=&kind=`.
- Table: `ID | Finding | Check | Asset | Description | Created` (generic
  columns) + **View** per row → drawer with
  `GET /api/gui/evidence/{id}?program_id=` full record (content preview,
  hash, provenance). Platform parity: `GET /api/evidence?program_id=&kind=&tag=`,
  create via **Add Evidence** form → `POST /api/evidence`.
- File download of evidence payloads needs NEW endpoint (§12); until then
  View shows metadata + inline content only.

### 5.18 SettingsScreen (`system/settings`) — `config:write`

Sections sidebar (10, single source of truth — replace the 9 stale
`navigation.ts` settings subtabs):
`general ⚙️ General`, `scanning 🔍 Scanning`, `network 🌐 Network`,
`discovery 📡 Recon / Discovery`, `crawl 🕷️ Crawler`,
`javascript 📜 JavaScript`, `email ✉️ Email`, `webintel 🧠 Web Intelligence`,
`reporting 📄 Reporting`, `advanced ⚡ Advanced`.
URL: `/system/settings/{sectionId}`.

Field grouping (`sectionFor` prefix rules — normative):

- `discovery`: keys starting `recon_`
- `crawl`: `crawl_*`
- `javascript`: `js_*`
- `email`: `email_*`
- `webintel`: `web_intel_*`
- `network`: `dns_*`, `proxy*`, `network_*`, `udp_*`, `proxies`,
  `egress_guard`, `allow_private`
- `scanning`: `rate_limit*`, `circuit*`, and `concurrency`,
  `per_request_delay`, `http_timeout`, `retry_backoff_base`,
  `max_retry_after`, `resume`, `passive_only`, `verify_ssl`, `user_agent`,
  `wordlist_file`, `speed`, `checkpoint_every`, `max_retries_per_host`,
  `require_authorization`
- `reporting`: `report_dir`, `audit_log`, `verify_*`
- `advanced`: `enable_bulk_persist`, `enable_wal`, `enable_accuracy`,
  `accuracy_second_pass`, `enable_monitor`, `enable_notify`, `recursive`,
  `enable_screenshots`, `enable_tls`, `enable_risk`, `enable_assets`
- `general`: everything else

Fields are **dynamic**: loaded from `GET /api/gui/config` →
`config.settings` (the `settings:` block of `scanner/config.yaml`, 17
top-level sections in file). Renderer by value type (existing):
boolean ⇒ checkbox; array ⇒ textarea (one value per line, numeric-token
coercion); number ⇒ number input; else text input. Labels = titleized key.

Header actions: **Revert** (disabled when clean), **Export YAML**
(wire to `POST /api/settings/export` — today client-side blob; keep blob
fallback), **Save Changes** (disabled when clean/saving) →
`POST /api/gui/config` (whole settings object). Notices:
`Settings saved successfully` / error text; `Loading settings...`;
`No fields in this section.` Dirty tracking vs. loaded snapshot.

Refactor completions for Settings: search-all-fields box (jumps to the
section containing the key), per-section field counts in the sidebar,
special pages replacing fake subtabs: **Appearance** (theme toggle =
Rail checkbox, same store), **About** (version/schema/health from
`GET /api/version` + `GET /api/health` + `GET /api/metrics` summary).
Canonical backend aliases to wire as alternates:
`GET /api/modules/settings/config`, `POST /api/modules/settings/config`,
`GET /api/settings`, `PUT /api/settings`.

### 5.19 DashboardScreen additions (`overview/dashboard`, generic + widgets)

Generic subtabs (§6) plus widgets in the metrics area:

- Metric cards: `Assets`, `Findings`, `Open`, `Queued`, `Workers`
  (backend `meta.cards`; parity `GET /api/stats`, `GET /api/dashboard`).
- **Activity feed** panel: `GET /api/gui/activity` (latest events list).
- **Accuracy** card: `GET /api/gui/accuracy?program_id=`.
- **Priorities** panel: `GET /api/intelligence/priorities?program_id=&limit=`
  top-5 with link to Intelligence module (§8).
- Charts (`has_charts=true`): severity distribution (from
  `GET /api/severity` enum + findings counts), findings trend sparkline
  (`GET /api/gui/analytics`).

---

## 6. Tab: Overview (`overview`)

| Module | Kind | Primary action | Subtabs (columns) |
|---|---|---|---|
| `dashboard` | generic + §5.19 widgets | — | `findings` Latest Findings (Asset=subdomain, Severity, Status); `tasks` Queue (ID, Task, Status, Queue) |
| `pipeline` | dedicated §5.2 | `Run Full Pipeline` | — |
| `analytics` | dedicated §5.1 | — | — |

Endpoints: `GET /api/modules/dashboard/config`, `…/subtabs/findings|tasks`,
`GET /api/stats`, `GET /api/dashboard`, `GET /api/severity`,
`GET /api/gui/activity`, `GET /api/gui/accuracy`, intelligence priorities.

## 7. Tab: Target (`target`)

| Module | Kind | Primary action | Subtabs (columns) |
|---|---|---|---|
| `target` | generic + ScopeEditor | `Run Recon` | `programs` (ID, Program, Status); `targets` (ID, Target=value, Type, Criticality); `scope` (ID, Type=kind, Target Type, Value) |
| `assets` | generic + drawer actions | `Run Discovery` | `all` (Asset=value, Type, Criticality) |

- Programs subtab row actions: **Open** (set active program), **Export**
  (`GET /api/gui/programs/{id}/export` or platform
  `GET /api/programs/{id}/export`), **Delete** (`DELETE /api/gui/programs/{id}`),
  **History** (`GET /api/gui/programs/{id}/history` → HistoryDialog payload).
- Program detail drawer: `GET /api/programs/{program_id}` (platform) /
  `GET /api/gui/programs` list row; edit name/platform/url/notes/status via
  `PATCH /api/programs/{program_id}` (platform; GUI PATCH parity = NEW §12).
- Notes: `GET/POST /api/programs/{id}/notes` in drawer Notes panel.
- Members: `POST /api/programs/{id}/members` Add Member form in drawer
  (GET members = NEW §12; render form + note until then).
- Targets: `GET /api/targets?program_id=&type=&status=&limit=&offset=`,
  **Add Target** (`POST /api/targets`, body TargetIn).
- Assets drawer actions: **Details** (`GET /api/assets/{id}?program_id=`),
  **History** (`GET /api/assets/{id}/history`, fallback
  `GET /api/assets/history?program_id=&asset=`), **Relations**
  (`GET /api/assets/{id}/relations`, fallback `/api/assets/relations`),
  **Enrich** (`POST /api/assets/enrich`), **Export** (`GET /api/assets/export?program_id=`),
  **Evidence download** (NEW §12; platform `GET /api/assets/{id}/evidence?out_dir=`
  writes server-side — do not wire directly), Intelligence links
  (`GET /api/intelligence/assets/{asset}`, `/neighbors`, `/cert`, `/dns`,
  `/whois`, `/domains` list parity `GET /api/domains?limit=&offset=`).

## 8. Tab: Recon (`recon`)

Modules: `recon`, `discovery`, `dns`, `technologies`, `fingerprints`
(dedicated §5.9), `email`, `historical`, **NEW `intelligence`** (§8.2).

### 8.1 Generic recon modules

| Module | Primary action | Subtabs (columns) | Run/data endpoints |
|---|---|---|---|
| `recon` | `Run Recon` (+ mode Passive/Active/Full, §4.4) | `passive` (ID, Kind, Query, Status); `active` (Asset, Source=source_id, Confidence); `dns` (Asset, Source, Confidence); `certs` (Asset, Source, Confidence); `subdomains` (Asset, Source, Confidence); `tech` (Asset, Technology, Version) | `GET /api/recon/passive?program_id=&limit=&offset=`, `…/active`, `…/results?source_id=`, `…/ports?asset=`, `…/jobs`; `POST /api/recon/run`; drawer: `GET /api/recon/export?root=&out_dir=` (server path — NEW download §12), **Import Nmap** `POST /api/recon/import-nmap` |
| `discovery` | `Run Discovery` | `subdomains` (Host, Service, Status, Last Seen); `recon` (Asset, Source, Confidence); `assets` (Asset, Type, Criticality) | generic subtab endpoints (workspace `discovery`) |
| `dns` | `Run DNS Collection` | `records` (Type, Name, Value, TTL); `certs` (Subject, Issuer, Not After) | generic; drawer: `GET /api/intelligence/dns?asset=`, `…/certs`, `…/cert` |
| `technologies` | `Run Web` | `stacks` (Asset, Technology=name, Category, Version) | `GET /api/tech?program_id=&category=`; parity `GET /api/web/technologies?asset=&category=` |
| `email` | `Run Email` | `infra` (Domain, Provider, MX, SPF, DMARC); `findings` (Domain, Check, Severity, Score); `meta` (Domain, Registrar, Country, ASN); `whois` (Domain, Registrar, Registrant) | `GET /api/email/infrastructure`, `…/findings`, `…/metadata`, `…/whois-history` (all `?program_id=&domain=`); `POST /api/email/scan` |
| `historical` | `Run Crawl` | `historical` (URL, Method, Status, First Seen, Last Seen) | generic subtab; parity `GET /api/intelligence/changes?since=` |

### 8.2 NEW module `intelligence` (Recon tab, label `Intelligence`)

Dedicated multi-subtab screen over `/api/intelligence/*`. Subtabs are
URL-bookmarked like generic ones. Controls per subtab:

| Subtab | Controls | Endpoint(s) |
|---|---|---|
| `summary` | metric cards + text summary | `GET /api/intelligence/summary` |
| `understand` | app-understanding narrative panel | `GET /api/intelligence/understand` |
| `ask` | question input + Ask button, answer panel | `POST /api/intelligence/ask?question=` |
| `hypotheses` | list + status | `GET /api/intelligence/hypotheses` |
| `priorities` | ranked table (score, asset, reason) | `GET /api/intelligence/priorities?limit=` |
| `entities` | type filter; **Resolve** button | `GET /api/intelligence/entities?entity_type=`, `POST /api/intelligence/entities/resolve` |
| `correlations` | groups table; contextual toggle; **Correlate finding** (finding select) | `GET /api/intelligence/correlations`, `…/correlations/contextual`, `POST /api/intelligence/correlate?finding_id=` |
| `reasoning` | list; add form (finding, type, hypothesis, evidence ids, confidence) | `GET/POST /api/intelligence/reasoning` |
| `notes` | list (finding/tag filters); add form (title, content, tags); edit inline | `GET/POST /api/intelligence/notes`, `PATCH /api/intelligence/notes/{note_id}` (delete = NEW §12) |
| `pipelines` | list; create form (name, stages); per-row Run/Pause/Resume | `GET/POST /api/intelligence/pipelines`, `POST …/{id}/run|pause|resume` (delete = NEW) |
| `events` | list; Unprocessed filter; **Process** per row | `GET /api/intelligence/events`, `…/events/unprocessed`, `POST /api/intelligence/events/{event_id}/process` |
| `snapshots` | list; **Create snapshot** (label, description); **Diff** vs selected | `GET /api/intelligence/snapshots`, `POST /api/intelligence/snapshot`, `GET …/snapshots/{id}/diff`, `GET /api/intelligence/memory/compare`, `…/memory/compare-programs`, `GET /api/intelligence/diff` |
| `scores` | asset scores table (type filter, min score) | `GET /api/intelligence/scores`, `…/score/assets` |
| `records` | kind/asset filters | `GET /api/intelligence/records?kind=&asset=` |
| `evidence` | asset/finding filters; add form (source module, type, content, title); link to finding | `GET/POST /api/intelligence/evidence`, `POST /api/intelligence/evidence/link` |
| `graph` | graph canvas (same component as §5.16) + asset search + depth control | `GET /api/intelligence/graph`, `…/graph/detailed?asset_type=&asset_value=&depth=` |
| `report` | full intel report render + **Export** (format select) | `GET /api/intelligence/report`, `GET /api/intelligence/export?format=` |
| cross-links | Applications/APIs/JS/Infra/Recon/Web/Targets views reused as subtabs or deep links | `GET /api/intelligence/applications`, `…/apis`, `…/javascript`, `…/infrastructure`, `…/recon`, `…/web`, `…/targets?type=` |

All intelligence POSTs take **query parameters** (declared backend
contract) — frontend sends query strings, not JSON bodies. Do not change
without a versioned backend endpoint (§12 note).

## 9. Tab: Attack Surface (`surface`)

| Module | Primary action | Subtabs (columns) | Notes/endpoints |
|---|---|---|---|
| `attack-surface` | `Run Correlation` | `domains` (Domain=value, Type, Criticality); `subdomains` (Host, Service, Status); `applications` (Application=name, Asset, Technology=tech); `apis` (Method, Path, Auth); `technologies` (Asset, Technology, Version); `relationships` (Source, Relation, Target); `risk` (ID, Asset=subdomain, Severity, Score) | `GET /api/domains`; risk parity `GET /api/intelligence/scores`; `GET /api/intelligence/applications`; web family below |
| `attack-paths` | `Run Analysis` | `paths` (ID, Source, Target, Severity) | graph renders §5.16 AttackPathScreen; data `GET /api/gui/attackpath`, `GET /api/intelligence/graph*` |
| `crawler` | `Start Crawl` | `urls` (URL, Method, Status); `endpoints` (Method, Path, Auth); `params` (Name, Location, Value); `js` (URL, Size, SHA256); `forms` (URL, Method, Action); `jobs` (ID, Seed, Status, Pages) | `GET /api/crawl/urls|endpoints|params|js|forms|jobs|tech|graph`, `POST /api/crawl/run`; legacy `/api/crawler/*` + `POST /api/crawler/run|resume` = compat aliases (UI wires `/crawl/*` only, §11) |
| `api` | `Run Crawl` | `specs` (ID, Format, Source, SHA256=content_hash); `rest` (Method, Path, Auth=auth_type, Source); `graphql` (ID, Endpoint, Schema Hash, Types); `tests` (ID, Endpoint, Kind, Status, Timestamp); `profiles` (ID, Name, Role, User=user_ref, Scopes); `access` (ID, Endpoint, Kind, Status, Timestamp); `map` (Endpoint, Role, Method, Allowed, Status) | `GET /api/api/specs`, `POST /api/api/specs` (import form: URL/body), `POST /api/api/discover`; `GET /api/api/endpoints`, `GET/POST /api/api/test(s)`; access family: `GET /api/access/profiles`, `POST /api/access/profiles`, `POST /api/access/test`, `GET /api/access/tests`, `GET /api/access/map`, `POST /api/access/map` (Rebuild button in `map`) |
| `graphql` | `Run Crawl` | `endpoints` (Method, Path, Auth, Source); `schemas` (ID, Endpoint, Schema Hash, Types, Queries) | via `api` module data; introspection run = generic `Run Crawl` |
| `parameters` | `Run Crawl` | `params` (Name, Location, Value, Source) | `GET /api/parameters?program_id=&risk=&location=&category=`, `GET /api/parameters/stats`, **Collect** `POST /api/parameters/collect`; parity `GET /api/web/parameters` |
| `javascript` | `Run Crawl` | `files` (URL, Size, SHA256, Source Map); `endpoints` (Method, URL, Line, Confidence); `secrets` (Kind, Preview=redacted_preview, Entropy, Line); `libraries` (Name, Version, Source) | `GET /api/js/files|endpoints|secrets?js_file_id=&kind=`; `POST /api/js/collect`, `POST /api/js/analyze` buttons in `files`; libraries derived from crawl tech `GET /api/crawl/tech` (no dedicated endpoint — note in UI empty text) |
| `network` | `Run Network` | `ports` (Asset, IP, Port, Service, Version); `services` (Asset, Port, Service, Banner); `exposures` (Asset, Type=exposure_type, Severity, Score); `assets` (Asset, IP, ASN, Organization=org) | `GET /api/network/banners|exposures|scans|services?program_id=&asset=`; ports parity `GET /api/recon/ports` |
| `cloud` | `Run Network` | `cloud` (Asset, Cloud, ASN, Organization) | filter of network assets where cloud field present |
| `storage` | `Run Network` | `storage` (Asset, Type, Severity, Score) | filter of exposures `exposure_type=storage*`; depth parity via Security `storage-probe` (§10) |

NEW module `browser` (label `Browser Runs`, under `crawler` as subtab `runs`
or standalone module — standalone preferred): table of runs
`GET /api/browser/runs?program_id=`, **New Browser Run** form →
`POST /api/browser/run` (url, actions/scenario JSON in textarea).

NEW subtab `http` under `attack-surface` (label `HTTP Observations`):
table `GET /api/http/observations?program_id=&url_id=&kind=&limit=`,
**Analyze** → `POST /api/http/analyze` (url/body form).

Web family under `attack-surface` (drawer/extra subtabs):
`GET /api/web/endpoints`, `…/technologies`, `…/favicons`, `…/robots`,
`…/sitemap`, `…/parameters` (all `?program_id=&asset=`),
**Run Web Scan** `POST /api/web/scan`.

## 10. Tab: Security (`security`)

### 10.1 Generic check modules (pattern)

Modules `auth`, `authz`, `misconfig`, `disclosure`, `headers`, `tls`, `csp`,
`cors`, `takeover` — each: primary action `Run {X} Check`, subtabs
`findings` (ID, Title, Asset, Severity, Confidence) and `evidence` (ID,
Check=check_name, Asset, Description, Created). Data via generic subtab
endpoints; run via `POST /api/modules/{id}/run`.
Drawer actions: **Open finding** (→ Findings detail), **View evidence**.

### 10.2 Backend-only security packs — add to navigation (refactor)

`scanner/gui/workspace.py` already serves these 22 modules generically;
the frontend nav omits them. Add each under Security with the §10.1 pattern
(same subtabs/columns; primary action = workspace `start.label`):

`library-cve` (Vulnerable Libraries), `hostheader` (Host Header), `crlf`
(CRLF Injection), `cache-deception` (Cache Deception), `graphql-depth`
(GraphQL Depth), `idor-scale` (IDOR Readiness), `race` (Race Conditions),
`smuggling` (Request Smuggling), `websocket` (WebSocket CSWSH),
`upload-xss` (Upload Stored XSS), `openapi-ingest` (OpenAPI Ingestion),
`content-discovery` (Content Discovery), `cms-pack` (CMS / Framework
Pack), `pii-sweep` (PII Sweep), `takeover-enrich` (Takeover Enrichment),
`jwt-attacks` (JWT Attacks), `ssrf-depth` (SSRF Depth), `dns-deep`
(DNS Deep (AXFR)), `storage-probe` (Storage Exposure), `biz-logic`
(Business Logic), `takeover-verify` (Takeover Verify), `dns-email`
(Email Auth Depth).

Plus existing nav-only security modules with dedicated/generic rendering:
`security` (Security Checks, §10.3), `active-confirm`, `detection` (§5.14),
`attackpath` (§5.16), `validate` (§5.10), `quality` (§5.11), `claims` (§5.12).

### 10.3 `security` module (Security Checks)

Subtabs `findings` (ID, Title, Asset, Severity, Confidence), `evidence`
(ID, Check, Asset, Description, Created). Primary action `Run All Checks`.
Run configuration panel (refactor completion — the 57 backend security
modules): module checklist loaded from **`GET /api/security/modules`**
(57 modules: 24 core + 33 packs, each name/description/category), each row
with checkbox; **Run Selected** → `POST /api/security/run {selected,…}`;
runs history table `GET /api/security/runs?program_id=&root=&check=`;
selected run → `GET /api/security/findings?run_id=` /
`GET /api/security/evidence?run_id=` in the subtabs.

### 10.4 `active-confirm` module

Primary action `Run Active Confirmation`; subtab `candidates`
(ID, Class, Status, Confidence, Location). Actions: **Run** (generic run),
row → ValidateScreen preselected, **Promote** on confirmed rows
(`POST /api/findings/promote`). Data parity:
`GET /api/gui/detect/candidates`, `GET /api/vuln/candidates`.

### 10.5 Authentication deep-dive (under `auth` module, extra subtabs)

| Subtab | Controls | Endpoints |
|---|---|---|
| `profiles` | list; create form; edit; delete (confirm) | `GET /api/auth/profiles?program_id=`, `POST /api/auth/profiles?program_id=`, `GET/PATCH/DELETE /api/auth/profiles/{profile_id}?program_id=` |
| `sessions` | list; **Refresh token**; **Verify** per row; revoke = NEW §12 | `GET /api/auth/sessions?program_id=`, `POST /api/auth/sessions/{id}/refresh`, `POST …/verify` |
| `flows` | kind filter table | `GET /api/auth/flows?program_id=&kind=` |
| `test-login` | profile select + URL input + **Test Login** | `POST /api/auth/test-login?program_id=&profile_id=&url=` |
| `analyze` | JWT textarea + **Analyze**; auth analyze form | `POST /api/auth/jwt`, `POST /api/auth/analyze` |

## 11. Tab: Findings (`findings`)

| Module | Kind | Subtabs (columns) | Controls/endpoints |
|---|---|---|---|
| `findings` | generic + triage drawer | `all` (ID, Title, Asset, Severity, Status, Check) | Filters: severity/status/service selects (`GET /api/findings?severity=&status=&service=&program_id=&limit=&offset=`; severity enum from `GET /api/severity`). Drawer: full detail `GET /api/findings/{id}`, evidence list `GET /api/findings/{id}/evidence`, **Transition** status select + note → `POST /api/findings/{id}/transition`, **Promote** `POST /api/findings/promote`, **New Finding** form `POST /api/findings`. Bulk transition = NEW §12. |
| `evidence` | dedicated §5.17 | — | as §5.17 |
| `timeline` | generic, `has_charts` | `events` (Time=timestamp, Type, Description, Asset) | chart: events per day/type; data generic subtab; parity `GET /api/intelligence/events`, `GET /api/intelligence/changes` |
| `reports` | dedicated §5.3 | `list` (ID, Name, Type, Created, Status) | as §5.3 |
| `kb` | dedicated §5.13 | — | as §5.13 |

## 12. Tab: Automation (`automation`)

| Module | Kind | Controls | Endpoints |
|---|---|---|---|
| `workflows` | generic → refactor to DAG/run screen | subtab `list` (ID, Name, Status, Last Run). **Run** per row; **Create Workflow** opens form (name + stage JSON/type) — create needs NEW §12 (only run exists); until then the button renders disabled with title. Run form: program (active), root override | `GET /api/workflows?program_id=&root=`, `POST /api/workflows/run`, `POST /api/gui/workflow/run`; runs parity `GET /api/automation?program_id=&workflow_id=`, `POST /api/automation` |
| `tasks` | dedicated §5.4 | as §5.4 | `GET /api/gui/queue`, queue POSTs, `GET /api/queue/jobs|stats|workers`, `GET /api/scans`, `POST /api/scans` |
| `schedule` | dedicated §5.5 | as §5.5 | `GET/POST /api/gui/schedule`, `POST /api/gui/schedule/run`, `GET /api/schedule`, `GET /api/schedule/runs` |
| `workers` | dedicated §5.15 | as §5.15 | `GET /api/queue/workers` / gui queue |

## 13. Tab: System (`system`) — `config:write` for all

| Module | Kind | Controls | Endpoints |
|---|---|---|---|
| `integrations` | dedicated §5.6 | as §5.6 (+ SSO providers, webhook status) | `GET/POST /api/gui/integrations`, `GET /api/integrations`, `GET /api/integrations/config`, `GET /api/sso/providers` |
| `apikeys` | dedicated §5.7 | as §5.7 | `GET /api/gui/apikeys`, `POST …/generate`, `POST …/revoke` |
| `users` | §5.8 | as §5.8 | `GET/POST /api/gui/users`, `PATCH/DELETE /api/gui/users/{id}` |
| `evidence` | dedicated §5.17 (same component as Findings route) | integrity view | `GET /api/gui/evidence*` |
| `settings` | dedicated §5.18 | as §5.18 (+ Appearance/About special pages) | §5.18 |

NEW modules under System:

- **`audit`** (Audit Log): table `GET /api/audit?limit=` (time, actor,
  action, target), subtab `security` `GET /api/audit/security?limit=`
  (auth events), **Export** (NEW §12; until then client-side CSV of the
  loaded page). Permission `config:write`.
- **`health`** (System Health): cards from `GET /api/health` (db, schema
  version), `GET /api/version`, `GET /api/metrics` (text metrics panel +
  parsed counters), `GET /api/ws/info` (connections), queue/worker summary
  (`GET /api/queue/stats`). **Refresh** button.
- **`providers`** (Recon Providers): `GET /api/providers` table
  (name, type, enabled, quota/status as returned).

## 14. Component inventory (42 files — keep, refactor in place)

Shell: `TitleBar, MenuBar, Toolbar, MainTabs (see §3.2), ModuleTabs, Rail,
LogDock, StatusBar`. Generic: `ModuleScreen, DataTable, SubTabs, Metrics,
PageHeader, Panel, ScopeEditor, AuthorizationPanel, HistoryDialog`.
Dedicated screens: `AnalyticsScreen, PipelineScreen, ReportsScreen,
TasksScreen, ScheduleScreen, WorkersScreen, IntegrationsScreen,
ApiKeysScreen, UsersScreen, FingerprintsScreen, ValidateScreen,
QualityScreen, ClaimsScreen, KbScreen, DetectionScreen, AttackPathScreen,
EvidenceScreen, SettingsScreen`. Overlays/auth: `LoginDialog, SetupDialog,
ProjectSelect, ProjectDialog, GlobalSearch, Notifications (panel + Toasts),
AccessDenied`. Hooks/store: `hooks/useApi.ts, hooks/useWebSocket.ts
(useLogWebSocket), store/appStore.ts, store/notifyStore.ts,
auth/permissions.ts, data/navigation.ts`.

Refactor rules for components: no component is deleted except the
`MainTabs` duplicate (§3.2 decision). `DataTable` gains the §4.4 grid
toolbar (filter/column chooser/pager/export) once, inherited by all tables.
`renderCell` rules (null⇒`(empty)`, objects⇒JSON code, hash/id keys⇒code)
are retained.

## 15. WebSocket contract

| Channel | Direction | Types | UI consumer |
|---|---|---|---|
| `ws://{host}/api/ws` (GUI server) | server→client | `connected`, `pong`, `log`, `log_batch`, job/module/finding update events | LogDock (`log*`, cap 500), ModuleScreen refetch (any type except `connected`/`pong`), StatusBar dot |
| `ws://{host}/api/ws/live` (platform) | server→client | live feed events | same consumers; refactor: single client subscribes to `/api/ws`, platform `/ws/live` kept as alias (document, don't double-subscribe) |
| `POST /api/ws/broadcast` | client→server (admin) | `{type, data}` fan-out | used by health screen **Broadcast test** button only |
| `GET /api/ws/info` | pull | connection counts | System Health |

Reconnect: exponential-ish fixed 3s retry (existing `useWebSocket`),
`connected` state drives LogDock dot. Message shape:
`{type, data?, timestamp?, level?, message?}`.

## 16. Endpoint coverage matrix (complete)

Every route in `scanner/platform/api/api.py` (215) and
`scanner/gui_server.py` (66). Platform routes are served under `/api`.
`primary` = the wiring the GUI must use; `alias` = documented duplicate
(wire once, keep route). Legacy `/crawler/*` mirrors `/crawl/*`.

### 16.1 Platform (`/api` prefix)

| Route | GUI location |
|---|---|
| `GET /access/map`, `POST /access/map` | Surface›APIs `map` (Rebuild) |
| `GET /access/profiles`, `POST /access/profiles` | Surface›APIs `profiles` |
| `POST /access/test`, `GET /access/tests` | Surface›APIs `access` |
| `GET /analytics` (×2 handlers — alias, wire once) | Overview›Analytics (§5.1 Format/Aggregate) |
| `POST /api/discover` | Surface›APIs specs actions |
| `GET /api/endpoints` | Surface›APIs `rest` |
| `GET /api/programs`, `POST /api/programs` | Target›programs (= `/programs` alias) |
| `GET /api/programs/{program_id}` | Target drawer (alias of `/programs/{id}`) |
| `GET /api/specs`, `POST /api/specs` | Surface›APIs `specs` (Import form) |
| `GET /api/sso/providers` | System›Integrations SSO (= `/sso/providers` alias) |
| `POST /api/test`, `GET /api/tests` | Surface›APIs `tests` (Run test) |
| `GET /assets`, `POST /assets/enrich` | Target›Assets (+drawer) |
| `GET /assets/export` | Assets **Export** |
| `GET /assets/history`, `GET /assets/relations` | Assets drawer (by-value variants) |
| `GET /assets/{asset_id}`, `GET /assets/{asset_id}/evidence`, `GET /assets/{asset_id}/history`, `GET /assets/{asset_id}/relations` | Assets drawer (evidence download = NEW §17 first) |
| `GET /audit`, `GET /audit/security` | System›Audit (NEW module) |
| `POST /auth/analyze`, `POST /auth/jwt` | Security›Authentication `analyze` |
| `GET /auth/flows` | Authentication `flows` |
| `GET /auth/profiles`, `POST /auth/profiles`, `GET/PATCH/DELETE /auth/profiles/{profile_id}` | Authentication `profiles` |
| `GET /auth/sessions`, `POST /auth/sessions/{id}/refresh`, `POST /auth/sessions/{id}/verify` | Authentication `sessions` |
| `POST /auth/test-login` | Authentication `test-login` |
| `GET /automation`, `POST /automation` | Automation›Workflows (runs) |
| `POST /browser/run`, `GET /browser/runs` | Surface›Browser (NEW) |
| `GET /crawl/endpoints`, `GET /crawl/forms`, `GET /crawl/graph`, `GET /crawl/jobs`, `GET /crawl/js`, `GET /crawl/params`, `GET /crawl/tech`, `GET /crawl/urls` | Surface›Crawler subtabs/graph |
| `POST /crawl/run` | Crawler **Start Crawl** |
| `GET /crawler/endpoints`, `GET /crawler/jobs`, `GET /crawler/js`, `GET /crawler/params`, `GET /crawler/stats`, `GET /crawler/technologies`, `GET /crawler/urls`, `POST /crawler/run`, `POST /crawler/resume` | legacy alias of `/crawl/*` (not separately wired) |
| `GET /dashboard` | Overview›Dashboard (fallback) |
| `GET /domains` | Surface›Attack Surface `domains` |
| `GET /email/findings`, `GET /email/infrastructure`, `GET /email/metadata`, `GET /email/whois-history`; `POST /email/scan` | Recon›Email (§8.1) |
| `GET /evidence`, `POST /evidence` | Findings›Evidence (§5.17) |
| `GET /findings`, `POST /findings`, `POST /findings/promote`, `GET /findings/{id}`, `GET /findings/{id}/evidence`, `POST /findings/{id}/transition` | Findings›Findings (§11) |
| `GET /health` | TitleBar/StatusBar/System›Health |
| `POST /http/analyze`, `GET /http/observations` | Surface›HTTP (NEW subtab) |
| `GET /integrations`, `GET /integrations/config` | System›Integrations (§5.6) |
| `GET /intelligence/apis`, `GET /intelligence/applications`, `GET /intelligence/assets/{asset}`, `GET /intelligence/cert`, `GET /intelligence/certs`, `GET /intelligence/changes`, `GET /intelligence/correlations`, `GET /intelligence/correlations/contextual`, `GET /intelligence/diff`, `GET /intelligence/dns`, `GET /intelligence/entities`, `GET /intelligence/events`, `GET /intelligence/events/unprocessed`, `GET /intelligence/evidence`, `GET /intelligence/export`, `GET /intelligence/graph`, `GET /intelligence/graph/detailed`, `GET /intelligence/hypotheses`, `GET /intelligence/infrastructure`, `GET /intelligence/javascript`, `GET /intelligence/memory/compare`, `GET /intelligence/memory/compare-programs`, `GET /intelligence/neighbors`, `GET /intelligence/notes`, `GET /intelligence/pipelines`, `GET /intelligence/priorities`, `GET /intelligence/reasoning`, `GET /intelligence/recon`, `GET /intelligence/records`, `GET /intelligence/report` (×2 alias), `GET /intelligence/score/assets`, `GET /intelligence/scores`, `GET /intelligence/snapshots`, `GET /intelligence/snapshots/{snapshot_id}/diff`, `GET /intelligence/summary`, `GET /intelligence/targets`, `GET /intelligence/understand`, `GET /intelligence/web`, `GET /intelligence/whois` | Recon›Intelligence (§8.2) + cross-links |
| `POST /intelligence/ask`, `POST /intelligence/correlate`, `POST /intelligence/entities/resolve`, `POST /intelligence/evidence`, `POST /intelligence/evidence/link`, `POST /intelligence/events/{event_id}/process`, `POST /intelligence/notes`, `POST /intelligence/pipelines`, `POST /intelligence/pipelines/{pipeline_id}/pause`, `POST /intelligence/pipelines/{pipeline_id}/resume`, `POST /intelligence/pipelines/{pipeline_id}/run`, `POST /intelligence/reasoning`, `POST /intelligence/snapshot` | Recon›Intelligence actions (§8.2) |
| `PATCH /intelligence/notes/{note_id}` | Intelligence `notes` edit |
| `GET /js/endpoints`, `GET /js/files`, `GET /js/secrets`; `POST /js/analyze`, `POST /js/collect` | Surface›JavaScript (§9) |
| `GET /kb`, `POST /kb` | Findings›KB (alias of `/gui/kb`) |
| `POST /login` | LoginDialog (compat; primary `/gui/login`) |
| `GET /metrics` | System›Health |
| `GET /network/banners`, `GET /network/exposures`, `GET /network/scans`, `GET /network/services` | Surface›Network (§9) |
| `GET /parameters`, `POST /parameters/collect`, `GET /parameters/stats` | Surface›Parameters |
| `GET /programs`, `POST /programs`, `DELETE /programs/{id}`, `GET /programs/{id}`, `PATCH /programs/{id}` | Target›programs, ProjectSelect |
| `GET /programs/{id}/export`, `/history` | Export button, HistoryDialog |
| `POST /programs/{id}/members` | Target drawer Members (GET = NEW) |
| `GET /programs/{id}/notes`, `POST /programs/{id}/notes` | Target drawer Notes |
| `GET /programs/{id}/scope`, `POST /programs/{id}/scope`, `DELETE /programs/{id}/scope/{rule_id}` | ScopeEditor, Target `scope` |
| `GET /providers` | System›Providers (NEW) |
| `GET /quality`, `POST /quality/hold` | Security›Quality (§5.11) |
| `GET /queue/jobs`, `/stats`, `/workers` | Automation›Tasks/Workers |
| `GET /recon/active`, `GET /recon/export`, `GET /recon/jobs`, `GET /recon/passive`, `GET /recon/ports`, `GET /recon/results`; `POST /recon/import-nmap`, `POST /recon/run` | Recon (§8.1) |
| `GET /reports` (×2 alias), `POST /reports`, `GET /reports/bugcrowd` | Findings›Reports (§5.3) |
| `GET /scans`, `POST /scans` | Automation›Tasks Scans subtab (§5.4) |
| `GET /schedule`, `GET /schedule/runs` | Automation›Schedule (§5.5) |
| `GET /security/evidence`, `/findings`, `/modules`, `/runs`; `POST /security/run` | Security›Security Checks (§10.3) |
| `GET /severity` | Findings filter enum, Dashboard legend |
| `GET /sso/providers` | System›Integrations SSO |
| `GET /stats` | Dashboard/StatusBar fallback |
| `GET /targets`, `POST /targets` | Target›targets |
| `GET /tech` | Recon›Technologies |
| `GET /validate`, `POST /validate` | Security›Validation (§5.10) |
| `GET /version` | TitleBar, Settings›About |
| `GET /vuln/candidates`, `POST /vuln/scan` | Security›Detection (§5.14) |
| `GET /web/endpoints`, `GET /web/favicons`, `GET /web/parameters`, `GET /web/robots`, `GET /web/sitemap`, `GET /web/technologies`; `POST /web/scan` | Surface›Attack Surface web family (§9) |
| `POST /webhook` | server-to-server receiver (UI: status card only, §5.6) |
| `GET /workflows`, `POST /workflows/run` | Automation›Workflows |
| `WS /ws/live` | §15 alias |

### 16.2 GUI server (`/api` prefix; paths below exclude it)

| Route | GUI location |
|---|---|
| `GET /gui/accuracy` | Quality + Dashboard card |
| `GET /gui/activity` | Dashboard feed |
| `GET /gui/analytics` | AnalyticsScreen |
| `GET /gui/apikeys`, `POST /gui/apikeys/generate`, `POST /gui/apikeys/revoke` | ApiKeysScreen |
| `GET /gui/attackpath` | AttackPathScreen |
| `GET /gui/claims`, `POST /gui/claims/init`, `POST /gui/claims/verify` | ClaimsScreen |
| `GET /gui/config`, `POST /gui/config` | SettingsScreen |
| `GET /gui/detect/candidates`, `GET /gui/detect/findings`, `POST /gui/detect/run` | DetectionScreen |
| `GET /gui/evidence`, `GET /gui/evidence/{evidence_id}` | EvidenceScreen |
| `GET /gui/fingerprints` | FingerprintsScreen |
| `GET /gui/integrations`, `POST /gui/integrations` | IntegrationsScreen |
| `GET /gui/jobs/{job_id}` | job polling (§1.3) |
| `GET /gui/kb`, `POST /gui/kb` | KbScreen |
| `POST /gui/login`, `POST /gui/logout`, `GET /gui/me`, `POST /gui/setup` | Login/Setup/App (§3.4) |
| `GET /gui/programs`, `POST /gui/programs`, `DELETE /gui/programs/{id}`, `GET /gui/programs/{id}/export`, `GET /gui/programs/{id}/history` | ProjectSelect/Toolbar/HistoryDialog |
| `GET /gui/programs/{id}/scope`, `POST …/scope`, `DELETE …/scope/{rule_id}` | ScopeEditor |
| `GET /gui/quality` | QualityScreen |
| `GET /gui/queue`, `POST /gui/queue/cancel|pause|resume` | Toolbar/TasksScreen |
| `GET /gui/reports`, `POST /gui/reports/generate` | ReportsScreen |
| `GET /gui/schedule`, `POST /gui/schedule`, `POST /gui/schedule/run` | ScheduleScreen |
| `GET /gui/users`, `POST /gui/users`, `PATCH /gui/users/{id}`, `DELETE /gui/users/{id}` | UsersScreen |
| `GET /gui/validate`, `POST /gui/validate/run` | ValidateScreen |
| `POST /gui/workflow/run` | PipelineScreen |
| `GET /health` | StatusBar/TitleBar/System Health |
| `GET /modules` | GlobalSearch index + Settings module list |
| `GET /modules/settings/config`, `POST /modules/settings/config` | Settings (alias of `/gui/config`) |
| `GET /modules/{module_id}/config` | generic engine meta |
| `POST /modules/{module_id}/run` | generic engine run + Toolbar Start |
| `GET /modules/{module_id}/subtabs/{subtab_id}` | generic engine rows |
| `GET /settings`, `PUT /settings`, `POST /settings/export` | Settings alternates (§5.18) |
| `WS /ws`, `POST /ws/broadcast`, `GET /ws/info` | §15 |
| `GET /{full_path:path}` | SPA fallback (server concern, no UI control) |

Count check: 215 platform + 66 GUI-server = **281 routes**, all mapped
above (aliases/duplicates counted once: `/analytics`×2, `/reports`×2,
`/intelligence/report`×2, `/api/*` mirrors, `/crawler/*` legacy).

## 17. Required new backend endpoints (gaps)

| # | Endpoint | UI consumer | Why |
|---|---|---|---|
| N1 | `GET /reports/{id}/download` (stream file) | ReportsScreen Download | generation returns server paths |
| N2 | `GET /assets/{id}/evidence/download` (zip stream) | Assets drawer | `out_dir` param is a server path |
| N3 | `GET /evidence/{id}/download` | EvidenceScreen View | payload files not streamable today |
| N4 | `GET /programs/{id}/members` | Target drawer Members | only POST exists |
| N5 | `PATCH /gui/programs/{id}` | ProjectSelect edit | GUI set has no update |
| N6 | `POST /workflows` + `PATCH/DELETE /workflows/{id}` | Workflows create/edit | only list+run exist |
| N7 | `PATCH/DELETE /gui/schedule/{id}` (+enable toggle) | ScheduleScreen row actions | only list/create/run |
| N8 | `PATCH/DELETE /kb/{id}` (and `/gui/kb/{id}`) | KbScreen | only list/add |
| N9 | `DELETE /intelligence/notes/{note_id}`, `DELETE /intelligence/pipelines/{id}` | Intelligence notes/pipelines | only add/edit/run/pause/resume |
| N10 | `POST /findings/bulk-transition`, `DELETE /findings/{id}` | Findings bulk actions | single transition only |
| N11 | `GET /quality/holds`, `DELETE /quality/holds/{id}` | QualityScreen Legal Holds | only POST hold |
| N12 | `DELETE /auth/sessions/{id}` | Authentication sessions | refresh/verify only |
| N13 | `GET /audit/export` | Audit Log Export | list only |
| N14 | `GET /gui/config/versions` (+rollback) | Settings history (optional panel) | DB config store has history, no endpoint |
| N15 | `POST /crawl/jobs/{id}/cancel`, `POST /scans/{id}/cancel` | Crawler/Tasks row actions | queue cancel is global only |
| N16 | `DELETE /gui/integrations/{name}`, `POST /gui/integrations/{name}/test` | IntegrationsScreen | save/list only |
| N17 | `POST /queue/jobs/{id}/retry` | TasksScreen | dead jobs unrecoverable from UI |

Until an N-endpoint lands, its control renders disabled with title
`Endpoint not yet available` — never a client-side fake.

## 18. Known defects to fix during refactor (not new features)

1. `App.tsx`: hard-coded `version="0.5.0"`, `dbName="scanner.db"`,
   `schemaVersion={32}` → wire `/api/version`, `/api/health` (schema is
   37 in `scanner/core/db.py`).
2. Toolbar chips `Auth: None`, `Rate: 10 req/s` hard-coded → `/gui/me`,
   config `rate_limit`.
3. Rail `Screen Index` advertises `F1`; only Ctrl/Cmd+K is handled →
   handle both.
4. `navigation.ts` settings subtabs (9: general/scanning/network/auth/
   storage/integrations/appearance/advanced/about) disagree with
   `SettingsScreen` sections (10, §5.18) → SettingsScreen wins;
   appearance/about become special pages.
5. Duplicate module ids: `evidence` in Findings + System tabs (one
   component, two routes — keep, document); `attack-paths` (Surface,
   generic) vs `attackpath` (Security, dedicated) → both render §5.16.
6. `SetupDialog` writes only localStorage → call `POST /api/gui/setup`.
7. `ModuleScreen` pages client-side over full results → server
   `limit/offset` (§1.3).
8. `SettingsScreen` Export YAML is client-side → prefer
   `POST /api/settings/export`.
9. Intelligence POSTs use query params — keep contract (§8.2); frontend
   must not send JSON bodies there.
10. 22 backend security-pack modules missing from frontend nav (§10.2).
11. `MainTabs` component unused/duplicated by `MenuBar` (§3.2).

## 19. Implementation phases (order matters)

One phase at a time; each ends green: `npm run build` in `gui/`, backend
tests for touched endpoints (`python -m pytest tests/test_gui_api.py
tests/test_scope_enforcement.py -q`, ~70s), then manual click-through of
the phase's screens at `.\venv\Scripts\python.exe -m scanner.main gui
--port 8090`.

- **Phase 0 — Freeze inventory.** Regenerate the route list from
  `api.py` + `gui_server.py` into §16; add a CI-style script asserting
  every route appears in §16 (path + method). Fix §18 items 1–3 (pure
  wiring, no layout change).
- **Phase 1 — Generic engine hardening.** `DataTable` grid toolbar
  (§4.4), server pagination, detail drawer (§4.3) with per-module row
  actions from §7–§13. No visual theme change.
- **Phase 2 — Stubbed screens completed.** Workflows run form (§12),
  Analytics format/aggregate + charts (§5.1), AttackPath graph (§5.16),
  Evidence integrity + View drawer (§5.17), Bugcrowd panel (§5.3),
  Dashboard widgets (§5.19).
- **Phase 3 — Navigation completion.** Add §10.2's 22 modules, `browser`
  module, `http` subtab, Intelligence module (§8.2), Authentication
  subtabs (§10.5). Reconcile settings sections (§18.4).
- **Phase 4 — New System modules.** Audit, Health, Providers (§13);
  Legal Holds panel (§5.11); Tasks scans subtab (§5.4).
- **Phase 5 — Endpoint gaps.** Implement §17 N1–N17 backend-first, then
  enable their controls one by one.
- **Phase 6 — Polish.** Saved views (column/filter presets per module in
  localStorage), widget show/hide on Dashboard, keyboard shortcuts help
  (`?` opens shortcut list in GlobalSearch), accessibility pass
  (focus-visible rings in `--burp`, aria labels on icon buttons, table
  headers scope). No theme changes beyond focus visibility.

## 20. Acceptance criteria

- [ ] §16 audit script passes: 281/281 routes mapped, zero orphans.
- [ ] Every §3 chrome control works (login→project→dashboard happy path;
  logout; theme toggle persists; Ctrl+K/F1 palette; queue pause/resume/
  cancel from both Toolbar and Tasks).
- [ ] Every module in §6–§13 opens, its subtabs load real rows (no mock
  fallback data anywhere — `useApi` never invents rows), its primary
  action runs or honestly reports `unsupported`.
- [ ] Every button in §5 dedicated screens calls its listed endpoint;
  disabled-with-title only where §17 says so.
- [ ] Permission matrix (§2.3) verified per role: viewer cannot open
  System/Settings/Users/ApiKeys/Integrations; operator cannot run-blocked
  actions without `scan:run`… (operator has it; viewer run buttons
  disabled).
- [ ] WS: log lines append in LogDock, module screens refetch on events,
  disconnect shows in LogDock + auto-reconnects.
- [ ] `npm run build` clean; `ruff check scanner tests` clean;
  `tests/test_gui_api.py` green.
- [ ] Theme diff review: `gui/src/index.css` tokens (§1.1) and shell
  metrics (§1.2) byte-identical except focus-visible additions.

## 21. Out of scope

- Any visual redesign, palette/font change, or layout re-shell.
- Changing backend route contracts (paths/methods/params) — additions
  only (§17).
- Mobile/responsive layouts (desktop workstation idiom is the product).
- Electron packaging changes.

## 22. Quick-wins backlog — endpoints exist, UI not yet built

Everything in this section can be implemented **without new backend
endpoints** (exceptions noted). It is an implementation-ordered index;
the normative per-control detail lives in the section referenced for
each item. Build order within this tier: 22.7 → 22.6 → 22.4 → 22.5 →
22.1 → 22.3 → 22.2 (matches §19 Phases 1–4).

### 22.1 Intelligence module (Recon tab) — spec §8.2

~55 `/api/intelligence/*` endpoints have no screen today. Add module
`intelligence` under Recon with subtabs: summary, understand, ask,
hypotheses, priorities, entities, correlations, reasoning, notes,
pipelines, events, snapshots (+diff/compare), scores, records, evidence,
graph, report — endpoints per §8.2. All POSTs take query parameters
(existing backend contract).

### 22.2 Audit Log, System Health, Providers (System tab) — spec §13

- **Audit**: `GET /api/audit`, `GET /api/audit/security` tables.
- **Health**: `GET /api/health`, `GET /api/version`, `GET /api/metrics`,
  `GET /api/ws/info`, `GET /api/queue/stats` cards/panel.
- **Providers**: `GET /api/providers` table.

### 22.3 Browser Runs + HTTP Observations (Attack Surface) — spec §9

- **Browser Runs**: `GET /api/browser/runs`, `POST /api/browser/run`.
- **HTTP Observations** subtab: `GET /api/http/observations`,
  `POST /api/http/analyze`.

### 22.4 Twenty-two security modules missing from nav — spec §10.2

Backend workspace already serves them generically; frontend navigation
omits them. Add under Security with the §10.1 pattern:
`library-cve`, `hostheader`, `crlf`, `cache-deception`, `graphql-depth`,
`idor-scale`, `race`, `smuggling`, `websocket`, `upload-xss`,
`openapi-ingest`, `content-discovery`, `cms-pack`, `pii-sweep`,
`takeover-enrich`, `jwt-attacks`, `ssrf-depth`, `dns-deep`,
`storage-probe`, `biz-logic`, `takeover-verify`, `dns-email`.

### 22.5 Authentication deep-dive subtabs — spec §10.5

Under `auth`: profiles CRUD (`/api/auth/profiles*`), sessions
refresh/verify (`/api/auth/sessions*`), flows (`/api/auth/flows`),
test-login (`POST /api/auth/test-login`), JWT/auth analyzers
(`POST /api/auth/jwt`, `POST /api/auth/analyze`).

### 22.6 Action buttons with live endpoints

| Button/location | Endpoint | Spec |
|---|---|---|
| Asset drawer: Enrich, History, Relations, Export, Details | `POST /api/assets/enrich`, `GET /api/assets/{id}/history`, `…/relations`, `GET /api/assets/export`, `GET /api/assets/{id}` | §7 |
| Finding drawer: Transition, Promote, evidence list | `POST /api/findings/{id}/transition`, `POST /api/findings/promote`, `GET /api/findings/{id}/evidence` | §11 |
| Parameters: Collect (+stats) | `POST /api/parameters/collect`, `GET /api/parameters/stats` | §9 |
| JavaScript: Collect, Analyze | `POST /api/js/collect`, `POST /api/js/analyze` | §9 |
| Email: Run Email scan | `POST /api/email/scan` | §8.1 |
| APIs `map` subtab: Rebuild | `POST /api/access/map` | §9 |
| Program drawer: Notes add/list, Members add | `GET/POST /api/programs/{id}/notes`, `POST /api/programs/{id}/members` (members list = N4, §17) | §7 |
| Reports: Bugcrowd generator panel | `GET /api/reports/bugcrowd` | §5.3 |
| Tasks: New Scan + scans history | `POST /api/scans`, `GET /api/scans` | §5.4 |
| Schedule: Runs history subtab | `GET /api/schedule/runs` | §5.5 |
| Quality: Legal Hold per issue | `POST /api/quality/hold` (list/release = N11, §17) | §5.11 |

### 22.7 Dashboard widgets — spec §5.19

- **Activity feed**: `GET /api/gui/activity`
- **Accuracy card**: `GET /api/gui/accuracy?program_id=`
- **Priorities panel**: `GET /api/intelligence/priorities?program_id=&limit=`
- Severity legend from `GET /api/severity`; fallback cards
  `GET /api/stats`, `GET /api/dashboard`.

## 23. Bucket B/C implementation status (implemented)

Implemented in `scanner/gui_server.py` (ops block after the module-run
handler; helpers `_ops_body/_ops_error/_ops_username/_backups_dir/
_backup_stamp/_list_backup_files/_updater_service/_screenshot_roots/
_wordlist_dir`) and wired to dedicated screens. Guards mirror §4:
`config:write` for admin mutations, `scan:run` for console/jobs/merge,
self-service account under the caller's own session. Confirmation-required
actions (`updater apply/rollback`, DB restore) require `{"confirm": true}`
plus a `window.confirm` in the UI. Config POST now snapshots the outgoing
config (`pre-gui-save`) via `ConfigVersionStore` before writing.

| Screen (tab › module) | Frontend | Endpoints |
|---|---|---|
| System › Updater | `SystemOps.tsx` `UpdaterScreen` | `GET /gui/updater/status`, `POST /gui/updater/check` (checksum+signature verified), `POST /gui/updater/download` (verify-only), `POST /gui/updater/apply` (confirm; helper install + relaunch), `POST /gui/updater/rollback` (confirm) |
| System › Backup & Database | `SystemOps.tsx` `BackupScreen` | `GET /gui/admin/db` (health + backups), `POST /gui/admin/backup`, `POST /gui/admin/restore` (confirm; pre-restore backup), `POST /gui/admin/vacuum`, `GET/POST /gui/config/versions`, `POST /gui/config/versions/restore` |
| Automation › Run Store | `CatalogScreens.tsx` `RunStoreScreen` | `GET /gui/runs?program_id=&limit=`, `GET/DELETE /gui/runs/{id}` (detail includes pending modules) |
| Automation › Module Catalog | `CatalogScreens.tsx` `CatalogScreen` | `GET /gui/catalog`, `POST /gui/catalog/expand` (preset → expanded modules) |
| Automation › CLI Reference | `CatalogScreens.tsx` `ReferenceScreen` | `GET /gui/reference?section=` — generated from the live Click tree |
| Automation › Console | `CatalogScreens.tsx` `ConsoleScreen` | `POST /gui/console/exec` — allowlisted verbs (`help`, `roots`, `history`, `health`, `show`, `reference`, `run`, `modules`, `resume`) plus module names via `gui_module_runner`; never shell |
| Surface › Screenshots | `SystemOps.tsx` `ScreenshotsScreen` | `GET /gui/screenshots`, `GET /gui/screenshots/file?path=` (traversal-guarded to screenshot/report roots) |
| System › Account & Security | `AccountScreen.tsx` | `GET /gui/account` (profile/sessions/history), `POST /gui/account/password` (revoke-all + relogin), `POST /gui/account/totp/setup` / `totp/confirm` / `totp/disable`, `POST /gui/account/sessions/revoke-all` |
| Target › Scope Tester | `ToolsScreens.tsx` `ScopeTesterScreen` | `POST /gui/scope-test` — per-rule verdicts from `ProgramScope` |
| System › Tools (proxy/wordlists/webhook) | `ToolsScreens.tsx` | `POST /gui/tools/proxy-test`, `GET /gui/tools/wordlists` + `preview?path=&limit=`, `POST /gui/tools/wordlists/upload`, `DELETE /gui/tools/wordlists?path=`, `POST /gui/tools/webhook-test` |
| Surface › API Explorer | `ExploreScreens.tsx` `ApiExplorerScreen` | `GET /gui/apiexplorer/routes` (live route table), `POST /gui/apiexplorer/call` (in-process proxy; `config:write`) |
| Automation › Job Inspector | `ExploreScreens.tsx` `JobInspectorScreen` | `GET /gui/jobs?status=&limit=`, `GET /gui/jobs/{id}/detail`, `POST /gui/jobs/{id}/retry` (dead→requeue; failed/cancelled→queued), `POST /gui/jobs/{id}/cancel` |
| Findings › Dedupe | `ExploreScreens.tsx` `DedupeScreen` | `GET /gui/findings/duplicates?program_id=` (asset/service/class/title groups), `POST /gui/findings/merge` (`set_finding_duplicate`, audited) |

Navigation entries added in `gui/src/data/navigation.ts`; routing in
`gui/src/App.tsx` (global screens exempt from the project-select gate);
permission overrides in `gui/src/auth/permissions.ts` (`account`,
`jobs`, `dedupe`, `scope-tester`, `runstore`, `catalog`, `reference`,
`screenshots` = `scan:read`; `console` = `scan:run`; `updater`, `backup`,
`tools`, `apiexplorer` = `config:write`). Generic fetch helpers
`guiGet/guiPost/guiDelete` live in `gui/src/hooks/useApi.ts`.

Verified: `npm run build` (tsc+vite) clean; `ruff check scanner/gui_server.py`
clean; `tests/test_gui_api.py` + `tests/test_scope_enforcement.py` pass;
endpoint smoke script exercises every new route (updater status, catalog,
reference, config versions, console, runs, jobs, screenshots, account,
proxy/webhook validation, apiexplorer, backup, wordlist CRUD).

## 24. Tier A implementation status (S22 backlog)

Implemented on top of the same engines/database the CLI uses. The React
screens authenticate with the `gui_token` cookie; a bridge in
`scanner/gui_server.py` checks the caller's RBAC permission (`scan:read`
for GET, `scan:run` for mutations) and forwards to the platform API
with the provisioned system key via `_gui_proxy`:

- `POST /gui/platform/call` - generic allowlisted bridge
  (`/assets`, `/findings`, `/parameters`, `/js`, `/email`, `/access`,
  `/auth`, `/programs`, `/scans`, `/schedule`, `/quality`,
  `/reports/bugcrowd`, `/browser`, `/http`, `/intelligence`,
  `/crawler`, `/evidence` prefixes). Body:
  `{method, path, body?, query?}`; response envelope
  `{status, http_status, result}`.
- `GET /gui/audit?security=0|1&limit=` - audit trail / security events.
- `GET /gui/health` - platform health + version + queue stats + task
  stats + workers (shared database).
- `GET /gui/providers`, `GET /gui/severity` - distributions.

Frontend (`gui/src/components/TierAScreens.tsx`, hook helper
`platformCall` in `useApi.ts`):

| Screen (tab > module) | Subtabs / content |
|---|---|
| Intelligence > Intelligence (new top-level tab) | summary, understand, ask, hypotheses, priorities, entities (+resolve), correlations (+correlate), reasoning (+add), notes (+add), pipelines (+create/run/pause/resume), events, snapshots (+create/diff), scores, records, evidence, graph (+detailed toggle), report (+JSON download) |
| Security > Auth Deep-Dive | profiles (+create/delete), sessions (+refresh/verify), flows, test-login, jwt, analyze |
| Surface > Browser Runs | run workflow form (workflow_id/steps/session_id/secrets JSON) + previous runs |
| Surface > HTTP Observations | re-analyze crawl job form + observations table |
| System > Audit Log | audit trail / security events streams |
| System > System Health | DB health, version, queue/task stats, workers, severity distribution |
| System > Providers | provider distribution |

The 22 security packs already served generically by
`scanner/gui/workspace.py` now have navigation entries
(`library-cve`, `hostheader`, `crlf`, `cache-deception`,
`graphql-depth`, `idor-scale`, `race`, `smuggling`, `websocket`,
`upload-xss`, `openapi-ingest`, `content-discovery`, `cms-pack`,
`pii-sweep`, `takeover-enrich`, `jwt-attacks`, `ssrf-depth`,
`dns-deep`, `storage-probe`, `biz-logic`, `takeover-verify`,
`dns-email`) with Findings/Evidence subtabs and their workspace
primary actions, so they run through the existing ModuleScreen
start flow.

S22.6 action buttons wired through the bridge: findings
transition/promote, asset enrich, parameter collect, JS
collect/analyze, email scan, access-map rebuild, recent scans,
program notes add/load, Bugcrowd reports (ModuleScreen Actions
panel); schedule recent-runs (ScheduleScreen); legal hold
(QualityScreen). S22.7 severity/widget data is on System Health.

Console (`POST /gui/console/exec`) gained read verbs `programs`,
`targets`, `findings`, `queue` (before the `scan:run` gate for
mutating verbs); existing verbs reuse `scanner.cli.repl.HELP`,
`scanner.cli.reference`, `RunStore` and `gui_module_runner` - no
separate command system.

Adapter bug fixes in `scanner/platform/api/api.py` exposed by the
bridge (routes previously called nonexistent methods):
`/auth/profiles` CRUD now uses the robust profile store
(`list/get/add/delete_robust_auth_profile`, matching
`session_manager`), and `/intelligence/notes` GET/POST/PATCH use
`search_notes`/`add_note("note", ...)`/direct row update.

Verified: `npm run build` clean (99 modules);
`ruff check scanner/gui_server.py scanner/platform/api/api.py`
clean; `tests/test_gui_api.py` + `tests/test_scope_enforcement.py`
(14 passed); targeted auth/intel crash regressions pass; endpoint
smoke exercises platform/call (summary, records, scores, browser
runs, http observations, schedule runs, auth profile CRUD,
intelligence notes/snapshots, jwt analyze, quality hold,
disallowed-prefix rejection), audit/health/providers/severity
bridges, console read verbs, and library-cve/websocket module
meta+data.
