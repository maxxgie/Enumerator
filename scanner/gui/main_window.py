"""Single-page application shell for the local security workstation."""

from __future__ import annotations

import html
import json

from . import workspace

NAV = [(m["id"], m["label"]) for m in workspace.MODULES]


def render(user: dict, programs: list[dict], current_pid: int | None,
           scope_rules: list[dict] | None = None) -> str:
    boot = {
        "user": user,
        "programs": programs,
        "program_id": current_pid,
        "scope_rules": scope_rules or [],
        "pages": [{"id": p, "label": label, "group": group}
                  for p, label, group in
                  [(m["id"], m["label"], m["group"]) for m in workspace.MODULES]],
    }
    boot_json = json.dumps(boot, default=str).replace("</", "<\\/")
    links = "\n".join(
        f'<a href="#{pid}" data-page="{pid}" data-group="{html.escape(group)}">'
        f'{html.escape(label)}</a>'
        for pid, label, group in
        [(m["id"], m["label"], m["group"]) for m in workspace.MODULES])
    global_links = "\n".join(
        f'<button class="side-link" data-page="{pid}" type="button">{html.escape(label)}</button>'
        for pid, label in [("target", "Current Target"), ("target", "Scope"),
                           ("workers", "Active Jobs"), ("findings", "Findings"),
                           ("reports", "Reports"), ("settings", "Settings")])
    options = "\n".join(
        f'<option value="{p["id"]}"{" selected" if p["id"] == current_pid else ""}>'
        f'{html.escape(str(p.get("name") or p["id"]))}</option>'
        for p in programs)
    if not options:
        options = '<option value="">No programs</option>'
    scope_options = "".join(
        f'<option value="{html.escape(str(r.get("value", "")))}">'
        f'{html.escape(str(r.get("kind", "allow")).title())}: '
        f'{html.escape(str(r.get("value", "")))}</option>'
        for r in (scope_rules or []))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Takeover Scanner — Security Workstation</title>
<link id="theme-style" rel="stylesheet" href="/gui/static/styles.css">
</head>
<body data-theme="dark">
<div class="app">
  <aside class="sidebar">
    <div class="brand"><span class="mark">TS</span><span>Security Workstation</span></div>
    <nav class="side-nav">{global_links}</nav>
    <div class="side-foot">
      <span class="muted">Local-only GUI</span>
      <button id="theme-toggle" class="ghost" type="button">Theme</button>
    </div>
  </aside>
  <main class="main">
    <header class="topbar">
      <div class="top-row">
        <div class="crumbs"><span id="page-title">Dashboard</span></div>
        <div class="top-actions">
          <select id="program-select" aria-label="Target program">{options}</select>
          <span id="engagement" class="badge">No engagement</span>
          <select id="scope-select" aria-label="Scope">
            <option value="">All in scope</option>{scope_options}
          </select>
          <span id="scope-status" class="badge">scope</span>
          <span id="scan-status" class="badge">idle</span>
          <input id="global-search" placeholder="Search assets, findings, IPs… (Ctrl+K)" aria-label="Global search">
          <button id="notifications" class="ghost" type="button">Notifications</button>
          <button id="refresh" class="ghost" type="button">Refresh</button>
          <button id="settings-link" class="ghost" type="button">Settings</button>
          <span class="user">{html.escape(str(user.get("username", "")))} <small>{html.escape(str(user.get("role", "")))}</small></span>
          <button id="logout" class="ghost" type="button">Logout</button>
        </div>
      </div>
      <nav class="top-tabs">{links}</nav>
    </header>
    <section id="view" class="view" aria-live="polite">
      <div class="loading">Loading…</div>
    </section>
    <footer class="console">
      <div class="console-head"><span>Console / Event Log</span><button id="console-clear" class="ghost" type="button">Clear</button></div>
      <div id="console-body" class="console-body"></div>
    </footer>
  </main>
</div>
<div id="modal" class="modal hidden" role="dialog" aria-modal="true">
  <div class="modal-box"><button id="modal-close" class="ghost" type="button">Close</button><div id="modal-body"></div></div>
</div>
<div id="toast" class="toast hidden" role="status"></div>
<script>window.GUI_BOOT = {boot_json};</script>
<script src="/gui/static/app.js"></script>
</body>
</html>"""