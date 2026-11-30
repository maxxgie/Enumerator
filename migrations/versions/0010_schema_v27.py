"""schema v27 (research knowledge base: kb_entries, kb_links, kb_attachments)

Revision ID: 0010_schema_v27
Revises: 0009_schema_v26
Create Date: 2026-11-30
"""
from alembic import op

from scanner.core.db import Base

revision = "0010_schema_v27"
down_revision = "0009_schema_v26"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '27')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '27' WHERE key = 'schema_version'")


def downgrade() -> None:
    pass