"""Tests for the auto-generated CLI command reference."""

from scanner.cli.reference import render


def test_reference_db_uses_placeholders_and_description():
    out = render(("db",))
    assert "python -m scanner.main db purge --db <DB> --retention-days <RETENTION_DAYS>" in out
    assert "Purge scan data older than the specified retention period." in out
    # no example values leak in
    assert "example.com" not in out
    assert "90" not in out


def test_reference_top_lists_groups_with_hint():
    out = render(())
    assert "use 'reference <group>'" in out
    assert "[command]" in out


def test_reference_nested_group():
    out = render(("program", "scope"))
    assert "python -m scanner.main program scope add" in out
    assert "Add an in-scope asset to a program." in out


def test_reference_unknown_section():
    assert render(("nope",)) == "unknown section: nope"


def test_reference_divides_commands():
    out = render(("db",))
    assert "-" * 72 in out