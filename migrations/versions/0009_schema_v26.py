"""schema v26 (technology intelligence: technologies, tech_assets, tech_rules)

Revision ID: 0009_schema_v26
Revises: 0008_schema_v25
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0009_schema_v26"
down_revision = "0008_schema_v25"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '26')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '26' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass