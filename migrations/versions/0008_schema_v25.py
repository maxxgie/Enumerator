"""schema v25 (bugcrowd report generation: templates, finding reports)

Revision ID: 0008_schema_v25
Revises: 0007_schema_v24
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0008_schema_v25"
down_revision = "0007_schema_v24"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '25')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '25' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass