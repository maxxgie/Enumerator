"""baseline schema v8

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-28
"""
from alembic import op

from scanner.core.db import Base

revision = "0001_baseline"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    Base.metadata.create_all(bind=op.get_bind())


def downgrade() -> None:
    pass