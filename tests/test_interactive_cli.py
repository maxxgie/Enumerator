import os
import tempfile

from click.testing import CliRunner

from scanner.cli.engagement import create_engagement
from scanner.cli.menu import run_console
from scanner.core.db import Database


def _engagement(tmp):
    return create_engagement(
        ["example.com", "*.example.org"],
        base_dir=os.path.join(tmp, "workspaces"),
        config_path=os.path.join(tmp, "config.yaml"),
        db_path=os.path.join(tmp, "scanner.db"),
        name="example-engagement",
    )


def test_create_engagement_writes_isolated_workspace_and_scope():
    tmp = tempfile.mkdtemp()
    eng = _engagement(tmp)
    assert os.path.exists(eng.db_path)
    assert os.path.exists(eng.config_path)
    assert os.path.isdir(eng.report_dir)
    cfg = eng.config
    assert cfg.scope.allow == ["example.com", "*.example.org"]
    assert cfg.authorization.program == "example-engagement"
    assert cfg.authorization.roots == ["example.com", "*.example.org"]
    assert cfg.settings.require_authorization is True
    db = Database(eng.db_path)
    assert db.get_program(eng.program_id)["name"] == "example-engagement"
    rules = db.list_scope_rules(eng.program_id)
    assert {r["value"] for r in rules} == {"example.com", "*.example.org"}
    db.close()


def test_interactive_menu_exits_cleanly():
    tmp = tempfile.mkdtemp()
    eng = _engagement(tmp)
    run_console(eng, iter(["0"]).__next__, max_iterations=1)


def test_existing_cli_groups_remain_registered():
    from scanner.main import cli
    for name in ("scan", "network", "email", "recon", "crawl", "asset"):
        assert name in cli.commands
    result = CliRunner().invoke(cli, ["--help"])
    assert result.exit_code == 0


def test_interactive_launcher_is_additional_not_replacement():
    from scanner.main import cli
    assert "interactive" in cli.commands
    assert "asset" in cli.commands