"""Tests for the guided, navigable console."""

import pytest

from scanner.cli.guide import run_guide


@pytest.fixture(autouse=True)
def _isolate_state(tmp_path, monkeypatch):
    import scanner.cli.guide as guide
    monkeypatch.setattr(guide, "STATE_PATH", tmp_path / ".active.json")


def _run(lines):
    it = iter(lines)
    out: list[str] = []

    def inp(_prompt=""):
        try:
            return next(it)
        except StopIteration as exc:
            raise EOFError from exc

    run_guide(input_func=inp, output_func=out.append)
    return "\n".join(out)


def test_guide_top_shows_categories_not_commands():
    out = _run(["exit"])
    assert "MAIN MODULES" in out
    assert "Recon & scanning" in out
    assert "Platform & operations" in out


def test_guide_targets_module_is_menu_one():
    out = _run(["1", "show", "exit"])
    assert "Targets" in out
    assert "scope-add" in out
    assert "TARGET" in out or "no active target" in out


def test_guide_category_then_command_shows_placeholders():
    out = _run(["Platform & operations", "db", "purge", "cancel", "..", "..", "exit"])
    assert "python -m scanner.main db purge --db <DB> --retention-days <RETENTION_DAYS>" in out
    assert "Purge scan data older than the specified retention period." in out


def test_guide_category_reference_lists_members():
    out = _run(["Recon & scanning", "reference", "..", "exit"])
    assert "python -m scanner.main recon run" in out


def test_guide_bad_category_is_reported():
    out = _run(["nope", "exit"])
    assert "no such module: nope" in out


def test_guide_empty_args_executes_command(monkeypatch):
    import scanner.cli.guide as guide

    calls: list[list[str]] = []
    monkeypatch.setattr(guide, "_run_cli",
                        lambda parts, _out: calls.append(parts))
    _run(["Platform & operations", "health", ""])
    assert calls == [["health"]]


def test_guide_injects_active_target(monkeypatch):
    import scanner.cli.guide as guide
    from scanner.cli.engagement import Engagement

    g = guide.Guide(input_func=lambda p="": "exit", output_func=lambda _: None)
    g.eng = Engagement(name="t", slug="t", program_id=7,
                       db_path="workspaces/t/scanner.db",
                       config_path="scanner/configs/t.yaml",
                       report_dir="workspaces/t/reports",
                       roots=["example.com"], asset_namespace="t")
    out = g._inject(["recon", "run", "--mode", "passive"])
    assert "--config" in out and "scanner/configs/t.yaml" in out
    assert "--db" in out and "workspaces/t/scanner.db" in out
    assert "--program" in out and "7" in out
    # user-provided values are not overridden
    out2 = g._inject(["recon", "run", "--program", "9"])
    assert "9" in out2 and out2.count("--program") == 1