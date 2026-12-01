"""schema v32 (consolidate legacy orgs into organizations)

Revision ID: 0015_schema_v32
Revises: 0014_schema_v31
Create Date: 2026-12-01
"""
from alembic import op

from scanner.core.db import Base

revision = "0015_schema_v32"
down_revision = "0014_schema_v31"
branch_labels = None
depends_on = None


def _copy_legacy_orgs(bind) -> None:
    """Best-effort copy of legacy ``orgs`` rows into ``organizations``."""
    try:
        rows = bind.exec_driver_sql("SELECT name FROM orgs").fetchall()
    except Exception:  # noqa: BLE001
        return
    for row in rows:
        name = row[0]
        exists = bind.exec_driver_sql(
            "SELECT 1 FROM organizations WHERE name = %(n)s",
            {"n": name}).scalar()
        if not exists:
            bind.exec_driver_sql(
                "INSERT INTO organizations (name, domain, notes, created_at) "
                "VALUES (%(n)s, '', '', CURRENT_TIMESTAMP)", {"n": name})


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    _copy_legacy_orgs(bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '32')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '32' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass