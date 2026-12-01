"""schema v31 (parameter intelligence: parameter_intel)

Revision ID: 0014_schema_v31
Revises: 0013_schema_v30
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0014_schema_v31"
down_revision = "0013_schema_v30"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '31')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '31' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass