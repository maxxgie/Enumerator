"""schema v28 (automation workflow engine: auto_workflows/runs/steps/schedules)

Revision ID: 0011_schema_v28
Revises: 0010_schema_v27
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0011_schema_v28"
down_revision = "0010_schema_v27"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '28')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '28' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass