"""Tests for Alembic migration chain and existing-DB upgrade path (hardening #14)."""

from __future__ import annotations

import importlib
from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from scanner.core.db import SCHEMA_VERSION, Base, Database

VERSIONS = Path(__file__).resolve().parent.parent / "migrations" / "versions"


def _load_migrations() -> dict:
    mods = {}
    for p in sorted(VERSIONS.glob("*.py")):
        mod = importlib.import_module(f"migrations.versions.{p.stem}")
        mods[mod.revision] = mod
    return mods


def test_migration_chain_is_linear_single_head() -> None:
    mods = _load_migrations()
    revisions = set(mods)
    downs = {m.down_revision for m in mods.values()}
    heads = revisions - downs
    assert heads == {"0015_schema_v32"}, f"unexpected head(s): {heads}"
    # every down_revision points at an existing revision (or base None)
    for rev, m in mods.items():
        assert m.down_revision is None or m.down_revision in revisions, (
            f"{rev} references missing down_revision {m.down_revision}")


def test_existing_db_upgrade_path(tmp_path) -> None:
    db_path = tmp_path / "existing.db"
    url = f"sqlite:///{db_path}"
    engine = create_engine(url)
    Base.metadata.create_all(bind=engine)
    # simulate a database at v31 with one preserved row
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '31')"))
        conn.execute(text(
            "INSERT INTO programs (name, platform, url, status, notes, "
            "scope_version, created_at, updated_at) VALUES "
            "('keep', 'private', '', 'active', '', 1, '2026-01-01', '2026-01-01')"))
    engine.dispose()

    cfg = Config(str(VERSIONS.parent.parent / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.stamp(cfg, "0014_schema_v31")
    command.upgrade(cfg, "head")

    db = Database(str(db_path))
    assert db.get_meta("schema_version") == SCHEMA_VERSION
    names = [p["name"] for p in db.list_programs()]
    assert "keep" in names, "existing data must survive the upgrade"
    db.close()


def test_fresh_db_upgrade_to_head(tmp_path) -> None:
    db_path = tmp_path / "fresh.db"
    url = f"sqlite:///{db_path}"
    cfg = Config(str(VERSIONS.parent.parent / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", url)
    command.upgrade(cfg, "head")
    db = Database(str(db_path))
    assert db.get_meta("schema_version") == SCHEMA_VERSION
    # orgs consolidated into organizations
    assert _org_table_exists(db) is False
    db.close()


def _org_table_exists(db) -> bool:
    with db.engine.connect() as conn:
        rows = conn.execute(text(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='orgs'"))
        return rows.first() is not None