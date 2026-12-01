"""Tests for HTTP/JS report exports (spec 14/15 reporting gap)."""

from __future__ import annotations

import json
from pathlib import Path

from scanner.core.db import Database
from scanner.reporting.report import Report


def _program(tmp_path: Path) -> tuple[Database, int]:
    db = Database(str(tmp_path / "t.db"))
    pid = db.create_program("p", url="https://example.test")
    return db, pid


def test_http_report_empty(tmp_path: Path) -> None:
    db, pid = _program(tmp_path)
    out = tmp_path / "reports"
    paths = Report(str(out)).save_http_report(db, pid)
    assert set(paths) == {"json", "markdown"}
    assert Path(paths["json"]).exists()
    assert Path(paths["markdown"]).exists()
    assert json.loads(Path(paths["json"]).read_text(encoding="utf-8")) == []
    assert "_No data._" in Path(paths["markdown"]).read_text(encoding="utf-8")
    db.close()


def test_js_report_empty(tmp_path: Path) -> None:
    db, pid = _program(tmp_path)
    out = tmp_path / "reports"
    paths = Report(str(out)).save_js_report(db, pid)
    assert set(paths) == {"json", "markdown"}
    assert Path(paths["json"]).exists()
    assert json.loads(Path(paths["json"]).read_text(encoding="utf-8")) == []
    db.close()


def test_reports_respect_out_dir(tmp_path: Path) -> None:
    db, pid = _program(tmp_path)
    custom = tmp_path / "custom"
    paths = Report(str(tmp_path / "ignored")).save_http_report(db, pid, custom)
    assert Path(paths["json"]).parent == custom
    db.close()