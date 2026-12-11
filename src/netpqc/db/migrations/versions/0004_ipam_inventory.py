"""IPAM sync metadata and per-host DCIM inventory

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-08 21:30:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("ipam", sa.JSON(), nullable=True))

    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        batch_op.add_column(sa.Column("inventory", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        batch_op.drop_column("inventory")

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.drop_column("ipam")
