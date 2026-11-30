"""schema v19 (authentication security)

Revision ID: 0002_schema_v19
Revises: 0001_baseline
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0002_schema_v19"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '19')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '19' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass