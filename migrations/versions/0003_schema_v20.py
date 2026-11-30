"""schema v20 (vulnerability research modules)

Revision ID: 0003_schema_v20
Revises: 0002_schema_v19
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0003_schema_v20"
down_revision = "0002_schema_v19"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '20')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '20' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass