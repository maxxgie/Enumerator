"""schema v22 (vulnerability validation engine)

Revision ID: 0005_schema_v22
Revises: 0004_schema_v21
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0005_schema_v22"
down_revision = "0004_schema_v21"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '22')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '22' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass