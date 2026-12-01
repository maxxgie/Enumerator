"""Wiring tests: analysis specs exposed via workflow, dashboard, and CLI.

These lock in the end-to-end wiring gaps closed for specs 02/05/06/07/08/09/10/11/12:
batch-safe analysis modules, dashboard pages, and CLI dispatch registration.
"""

from __future__ import annotations

import asyncio
import tempfile
from types import SimpleNamespace

from scanner.core.db import Database
from scanner.reporting.dashboard import _BUILDERS, PAGES
from scanner.workflow import module_names
from scanner.workflow.workflows import (
    access_map,
    api_discover,
    auth_analyze,
    http_analyze,
    js_analyze,
    validate,
)

NEW_MODULES = ["api", "access", "http", "js", "auth", "validate"]
NEW_PAGES = ["http", "js", "access", "auth", "vuln", "browser", "validate"]


def _db():
    db = Database(tempfile.mkdtemp() + "/wiring.db")
    pid = db.create_program("p")
    return db, pid


def test_analysis_modules_registered():
    names = set(module_names())
    for name in NEW_MODULES:
        assert name in names, f"missing workflow module: {name}"


def test_analysis_modules_have_valid_dependencies():
    from scanner.workflow.workflows import MODULES
    names = {m.name for m in MODULES}
    for m in MODULES:
        for dep in m.dependencies:
            assert dep in names, f"{m.name} depends on unknown module {dep}"


def test_dashboard_pages_registered():
    for name in NEW_PAGES:
        assert name in PAGES, f"missing dashboard page: {name}"
        assert name in _BUILDERS, f"missing dashboard builder: {name}"
    # every page has a builder
    assert set(PAGES) == set(_BUILDERS)


def test_cli_groups_registered():
    from scanner.main import cli
    for name in ["tech", "kb", "dashboard", "analytics", "quality",
                 "api", "access", "http", "js"]:
        assert name in cli.commands, f"CLI group not registered: {name}"


def test_analysis_runners_are_offline_safe_on_empty_db():
    db, pid = _db()
    ctx = SimpleNamespace(db=db, program_id=pid, cfg_dict={})
    # http/js skip when there is no crawl job; api/access return dicts.
    assert asyncio.run(http_analyze(ctx)).get("skipped") is True
    assert asyncio.run(js_analyze(ctx)).get("skipped") is True
    assert isinstance(asyncio.run(api_discover(ctx)), dict)
    assert isinstance(asyncio.run(access_map(ctx)), dict)
    # auth skips with no flows; validate aggregates to zero.
    assert asyncio.run(auth_analyze(ctx)).get("skipped") is True
    assert asyncio.run(validate(ctx)).get("count") == 0
    db.close()