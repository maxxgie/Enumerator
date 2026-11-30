"""schema v29 (analytics: analytics_daily/tech/severity)

Revision ID: 0012_schema_v29
Revises: 0011_schema_v28
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0012_schema_v29"
down_revision = "0011_schema_v28"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '29')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '29' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass