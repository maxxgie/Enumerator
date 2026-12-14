"""Static regression tests for the GUI navigation data and chrome wiring.

The navigation reorganization (workflow-ordered tabs, grouped module bars,
persistent per-project tab chrome) lives entirely in frontend source, so
these tests pin the invariants directly against that source:

- top-level tabs keep workflow order (later-stage outputs last);
- grouped tabs partition their module list exactly (no dupes/omissions);
- every navigation module has a definition in the modules array;
- dedicated placeholder modules carry no dead subtabs;
- App renders the module chrome for every screen while ModuleScreen does
  not (avoids both missing and duplicate bars);
- nav memory (including the cold-load ``__last__`` position) is persisted.
"""

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
GUI_SRC = REPO / "gui" / "src"

EXPECTED_TAB_ORDER = [
    "overview", "target", "recon", "surface", "security",
    "findings", "intelligence", "automation", "system",
]

# Modules rendered by dedicated screens that ignore subtab ids entirely;
# a leftover single subtab would render a dead placeholder tab bar.
NO_SUBTAB_MODULES = ["reports", "schedule", "integrations", "workers"]


def _navigation_text() -> str:
    text = (GUI_SRC / "data" / "navigation.ts").read_text(encoding="utf-8")
    parts = text.split("export const modules", 1)
    assert len(parts) == 2, "navigation.ts must export navigation then modules"
    return parts[0], parts[1]


def _tab_blocks(nav_text: str):
    """Yield (tab_id, block_text) slices in declaration order."""
    matches = list(re.finditer(r"(?m)^    id: '([^']+)',", nav_text))
    blocks = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(nav_text)
        blocks.append((m.group(1), nav_text[m.start():end]))
    return blocks


def _module_def_blocks(modules_text: str):
    """Yield (module_id, block_text) slices in declaration order."""
    matches = list(re.finditer(r"(?m)^    id: '([^']+)',", modules_text))
    blocks = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(modules_text)
        blocks.append((m.group(1), modules_text[m.start():end]))
    return blocks


def test_tab_order_is_workflow_ordered():
    nav_text, _ = _navigation_text()
    tab_ids = [tab_id for tab_id, _ in _tab_blocks(nav_text)]
    assert tab_ids == EXPECTED_TAB_ORDER, tab_ids


def test_groups_partition_each_tab_exactly():
    nav_text, _ = _navigation_text()
    for tab_id, block in _tab_blocks(nav_text):
        tab_modules = re.findall(r"\{ id: '([^']+)'", block)
        assert len(tab_modules) == len(set(tab_modules)), tab_id
        grouped = []
        for _label, ids in re.findall(
                r"\{ label: '([^']+)', modules: \[([^\]]*)\] \}", block):
            group_ids = re.findall(r"'([^']+)'", ids)
            assert group_ids, (tab_id, _label)
            grouped.extend(group_ids)
        if grouped:
            assert len(grouped) == len(set(grouped)), f"{tab_id}: duplicate grouped module"
            assert set(grouped) == set(tab_modules), (
                f"{tab_id}: groups {sorted(set(grouped) ^ set(tab_modules))} "
                "do not partition the tab modules")


def test_every_nav_module_has_a_definition():
    nav_text, modules_text = _navigation_text()
    nav_modules = set()
    for _, block in _tab_blocks(nav_text):
        nav_modules.update(re.findall(r"\{ id: '([^']+)'", block))
    def_ids = [mid for mid, _ in _module_def_blocks(modules_text)]
    assert len(def_ids) == len(set(def_ids)), "duplicate module definitions"
    missing = nav_modules - set(def_ids)
    assert not missing, f"nav modules without definitions: {sorted(missing)}"


def test_no_duplicate_nav_ids_or_labels_across_tabs():
    nav_text, _ = _navigation_text()
    pairs = re.findall(r"\{ id: '([^']+)', label: '([^']+)' \}", nav_text)
    ids = [mid for mid, _ in pairs]
    labels = [label for _, label in pairs]
    assert len(ids) == len(set(ids)), "a module id appears in more than one tab"
    assert len(labels) == len(set(labels)), "two nav entries share one label"


def test_dedicated_modules_have_no_dead_subtabs():
    _, modules_text = _navigation_text()
    defs = dict(_module_def_blocks(modules_text))
    for mid in NO_SUBTAB_MODULES:
        assert mid in defs, mid
        assert "subtabs: []" in defs[mid], f"{mid} should have no subtabs"


def test_module_chrome_owned_by_app_not_module_screen():
    app_tsx = (GUI_SRC / "App.tsx").read_text(encoding="utf-8")
    module_screen = (GUI_SRC / "components" / "ModuleScreen.tsx").read_text(encoding="utf-8")
    assert "<ModuleTabs" in app_tsx, "App must render the module chrome above every screen"
    assert "<ModuleTabs" not in module_screen, "ModuleScreen must not duplicate the chrome"


def test_nav_memory_persisted_including_last_position():
    store = (GUI_SRC / "store" / "appStore.ts").read_text(encoding="utf-8")
    app_tsx = (GUI_SRC / "App.tsx").read_text(encoding="utf-8")
    assert "navMemory: state.navMemory" in store, "navMemory must be in persist partialize"
    assert "__last__" in app_tsx, "App must record/restore the last position for cold loads"


def test_grouped_module_tabs_are_clickable_group_subtabs_and_wrap():
    tabs = (GUI_SRC / "components" / "ModuleTabs.tsx").read_text(encoding="utf-8")
    css = (GUI_SRC / "index.css").read_text(encoding="utf-8")
    assert "grouptab" in tabs, "group captions must render as clickable grouptab buttons"
    assert "modgroup-tabs" in tabs and "modgroup-row" in tabs
    assert "activeGroup" in tabs, "active group must derive from the active module"
    assert tabs.count("onModuleChange(target.id)") == 1, (
        "clicking a group subtab must land on its first accessible module")
    assert "modgroup-label" not in tabs, "passive group captions must be gone"
    row_rule = re.search(r"\.modgroup-row \{[^}]*\}", css)
    assert row_rule and "flex-wrap: wrap" in row_rule.group(0), (
        "module rows must wrap so large groups fit the window")
    tabs_rule = re.search(r"\.modgroup-tabs \{[^}]*\}", css)
    assert tabs_rule and "flex-wrap: wrap" in tabs_rule.group(0)


def test_intelligence_tabrow_groups_are_clickable_group_subtabs():
    tier_a = (GUI_SRC / "components" / "TierAScreens.tsx").read_text(encoding="utf-8")
    css = (GUI_SRC / "index.css").read_text(encoding="utf-8")
    assert "tabgroup-tabs" in tier_a and "grouptab" in tier_a, (
        "Intelligence group captions must render as clickable grouptab buttons")
    assert "tabgroup-label" not in tier_a, "passive group captions must be gone"
    assert ".tabgroup-label" not in css, "dead caption CSS must be removed"
    assert "onPick(target.id)" in tier_a, (
        "clicking a group subtab must land on its first tab")
    row_rule = re.search(r"\.tabgroup-row \{[^}]*\}", css)
    assert row_rule and "flex-wrap: wrap" in row_rule.group(0)
    tabs_rule = re.search(r"\.tabgroup-tabs \{[^}]*\}", css)
    assert tabs_rule and "flex-wrap: wrap" in tabs_rule.group(0)

    tabs_block = tier_a.split("const INTEL_TABS", 1)[1].split("const INTEL_GROUPS", 1)[0]
    tab_ids = re.findall(r"\{ id: '([^']+)', label:", tabs_block)
    groups_block = tier_a.split("const INTEL_GROUPS", 1)[1].split(
        "export function IntelligenceScreen", 1)[0]
    grouped_ids = []
    for _label, ids in re.findall(r"\{ label: '([^']+)', ids: \[([^\]]*)\] \}", groups_block):
        grouped_ids.extend(re.findall(r"'([^']+)'", ids))
    assert grouped_ids and len(grouped_ids) == len(set(grouped_ids)), "duplicate Intelligence group tab"
    assert set(grouped_ids) == set(tab_ids), (
        f"INTEL_GROUPS {sorted(set(grouped_ids) ^ set(tab_ids))} do not partition INTEL_TABS")


# Modules rendered by dedicated screens (App.tsx special cases) whose
# subtab ids/columns are owned by the screen, not by ModuleScreen +
# workspace.load. Exempt from nav<->backend parity.
DEDICATED_PARITY_EXEMPT = set(NO_SUBTAB_MODULES) | {
    "settings", "pipeline", "tasks", "evidence", "schedule",
}


def _nav_subtab_columns(block: str):
    """(subtab_id -> [column keys]) for one module definition block."""
    out = {}
    for subtab_id, _label, cols in re.findall(
            r"id: '([^']+)',\s*label: '([^']+)',\s*columns: \[([^\]]*)\]",
            block, flags=re.DOTALL):
        out[subtab_id] = re.findall(r"key: '([^']+)'", cols)
    return out


def test_nav_backend_subtab_column_parity():
    """navigation.ts subtabs/columns must match workspace.load exactly.

    ModuleScreen falls back to nav columns when the backend returns
    none, so drift shows up as blank/wrong columns in the GUI. Every
    workspace-registered module that ModuleScreen renders must agree.
    """
    import os
    import tempfile

    os.environ.setdefault("SCANNER_ENCRYPTION_KEY", "test-key")
    from scanner.core.db import Database
    from scanner.gui import workspace

    _, modules_text = _navigation_text()
    defs = dict(_module_def_blocks(modules_text))

    db = Database(tempfile.mkdtemp() + "/parity.db")
    try:
        pid = db.create_program("parity")
        mismatches = []
        for spec in workspace.MODULES:
            mid = spec["id"]
            if mid in DEDICATED_PARITY_EXEMPT or mid not in defs:
                continue
            nav_tabs = _nav_subtab_columns(defs[mid])
            payload = workspace.load(db, pid, None, mid, None)
            backend_tabs = {
                t["id"]: [c[0] for c in t["result"]["columns"]]
                for t in payload.get("subtabs") or []
            }
            if nav_tabs != backend_tabs:
                mismatches.append((mid, nav_tabs, backend_tabs))
        assert not mismatches, (
            "nav/backend subtab-column drift:\n" + "\n".join(
                f"{mid}: nav={nav} backend={backend}"
                for mid, nav, backend in mismatches))
    finally:
        db.close()
