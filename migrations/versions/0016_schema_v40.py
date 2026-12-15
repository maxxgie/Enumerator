"""schema v40 (AEK: executions, execution_nodes, action_proposals)

Revision ID: 0016_schema_v40
Revises: 0015_schema_v32
Create Date: 2026-12-15

Additive only: create_all picks up the new AEK tables on existing databases.
The v32->v39 drift in code (additive columns via _ensure_program_columns) is
not rewritten here; this migration brings the Alembic head forward so fresh
``alembic upgrade head`` databases and code-created databases converge.
"""
from alembic import op

from scanner.core.db import Base

revision = "0016_schema_v40"
down_revision = "0015_schema_v32"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '40')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '40' WHERE key = 'schema_version'")


def downgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("DROP TABLE IF EXISTS action_proposals")
    bind.exec_driver_sql("DROP TABLE IF EXISTS execution_nodes")
    bind.exec_driver_sql("DROP TABLE IF EXISTS executions")
    bind.exec_driver_sql(
        "UPDATE meta SET value = '32' WHERE key = 'schema_version'")
