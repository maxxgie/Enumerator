"""Tests for the typed-command REPL (scanner.cli.repl)."""

import os
import shutil

from scanner.cli.engagement import Engagement
from scanner.cli.repl import Repl
from scanner.cli.workflow import InteractiveWorkflow
from scanner.core.db import Database


def _engagement(tmp: str) -> Engagement:
    db_path = os.path.join(tmp, "scanner.db")
    cfg_path = os.path.join(tmp, "cfg.yaml")
    shutil.copy("scanner/config.yaml", cfg_path)
    db = Database(db_path)
    pid = db.create_program("bitso")
    db.close()
    return Engagement(
        name="bitso", slug="bitso", program_id=pid, db_path=db_path,
        config_path=cfg_path, report_dir=os.path.join(tmp, "reports"),
        roots=["bitso.com", "nvio.mx"], asset_namespace="bitso")


def test_repl_dispatch_routes_to_workflow(tmp_path, monkeypatch):
    eng = _engagement(str(tmp_path))
    calls = []
    monkeypatch.setattr(
        InteractiveWorkflow, "recon",
        lambda self, mode="passive": calls.append(("recon", mode)) or {"assets": 1})
    monkeypatch.setattr(
        InteractiveWorkflow, "takeover",
        lambda self: calls.append(("takeover",)) or [{"host": "x"}])
    monkeypatch.setattr(
        InteractiveWorkflow, "crawl",
        lambda self, max_pages=50: calls.append(("crawl", max_pages)) or {"pages": 2})

    out = []
    r = Repl(eng, output_func=out.append)
    try:
        assert r.dispatch("recon active") is True
        assert r.dispatch("takeover") is True
        assert r.dispatch("crawl 10") is True
        assert r.dispatch("roots") is True
        assert r.dispatch("bogus") is True
        assert r.dispatch("db stats --db " + eng.db_path) is True
        assert r.dispatch("exit") is False
    finally:
        r.close()
    assert ("recon", "active") in calls
    assert ("takeover",) in calls
    assert ("crawl", 10) in calls


def test_repl_loop_stops_on_eof(tmp_path, monkeypatch):
    eng = _engagement(str(tmp_path))
    monkeypatch.setattr(
        InteractiveWorkflow, "health", lambda self: {"status": "ok"})
    lines = iter(["health", "exit"])
    r = Repl(eng, input_func=lambda prompt="": next(lines),
             output_func=lambda _: None)
    r.loop()  # must terminate via 'exit' without hanging
    r.close()