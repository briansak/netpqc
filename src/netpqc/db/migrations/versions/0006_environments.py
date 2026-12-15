"""Environments: named groups of scans, and a scan's environment

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-15 15:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "environments",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("description", sa.String(500), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("environment_id", sa.Integer(), nullable=True))
        batch_op.create_index("ix_scans_environment_id", ["environment_id"])
        batch_op.create_foreign_key(
            "fk_scans_environment_id",
            "environments",
            ["environment_id"],
            ["id"],
            ondelete="SET NULL",
        )


def downgrade() -> None:
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_constraint("fk_scans_environment_id", type_="foreignkey")
        batch_op.drop_index("ix_scans_environment_id")
        batch_op.drop_column("environment_id")
    op.drop_table("environments")
