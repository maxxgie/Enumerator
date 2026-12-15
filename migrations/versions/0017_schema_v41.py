"""schema v41 (canonical asset/evidence graph: graph_nodes, graph_edges,
graph_node_sources)

Revision ID: 0017_schema_v41
Revises: 0016_schema_v40
Create Date: 2026-12-15

Additive only: create_all picks up the new canonical graph tables.
Legacy stores are untouched; CanonicalGraphStore projects them into the
graph with provenance rows (graph_node_sources).
"""
from alembic import op

from scanner.core.db import Base

revision = "0017_schema_v41"
down_revision = "0016_schema_v40"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    row = bind.exec_driver_sql(
        "SELECT value FROM meta WHERE key = 'schema_version'").scalar()
    if row is None:
        bind.exec_driver_sql(
            "INSERT INTO meta (key, value) VALUES ('schema_version', '41')")
    else:
        bind.exec_driver_sql(
            "UPDATE meta SET value = '41' WHERE key = 'schema_version'")


def downgrade() -> None:
    bind = op.get_bind()
    bind.exec_driver_sql("DROP TABLE IF EXISTS graph_node_sources")
    bind.exec_driver_sql("DROP TABLE IF EXISTS graph_edges")
    bind.exec_driver_sql("DROP TABLE IF EXISTS graph_nodes")
    bind.exec_driver_sql(
        "UPDATE meta SET value = '40' WHERE key = 'schema_version'")
