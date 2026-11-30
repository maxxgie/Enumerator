"""schema v24 (evidence management: store, links, hash chain)

Revision ID: 0007_schema_v24
Revises: 0006_schema_v23
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0007_schema_v24"
down_revision = "0006_schema_v23"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '24')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '24' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass