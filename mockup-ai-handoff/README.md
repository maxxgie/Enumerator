# AI handoff bundle — Takeover Scanner Security Workstation UI

| File | Use |
|---|---|
| `PROMPT.md` | Paste this as the instruction to the coding model |
| `ui-spec.json` | Machine-readable source of truth (navigation, 37 modules, sub-tabs, columns, settings) |
| `SCREENS.md` | Readable screen-by-screen sheet |
| `mockups/` | The 43 generated pages + `assets/` + `_build_ui.py` (the generator) |

## How to hand this to a model

1. Give it the whole folder (or the zip) — attachments, repo, or a project it can read.
2. Paste `PROMPT.md` as the task.
3. Ask it to read `ui-spec.json` first, then look at `mockups/index.html` and two or three
   module pages, and only then start coding.
4. Work in slices: shell + navigation first, then one main tab at a time, checking each
   against the matching mockup page.

## Size notes

- `ui-spec.json` is compact (tens of KB) and is the part worth putting in a context window.
- The HTML pages are ~20–28 KB each; do not paste them all. Point the model at the file
  and let it read what it needs.
- `mockups/_build_ui.py` is the generator — useful for exact markup, not for shipping.
