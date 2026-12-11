"""NSA CSA PP-26-4956 tags on findings, and host isolation flags

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-09 10:00:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_VECTORS = ("HNDL", "TNFL", "HYBRID_TRANSITION", "N/A")


def upgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column(
                "threat_vector",
                sa.Enum(*_VECTORS, name="threatvector", native_enum=False, length=32),
                nullable=True,
            )
        )
        batch_op.add_column(sa.Column("csa_action_reference", sa.String(160), nullable=True))
        batch_op.add_column(sa.Column("finding_code", sa.String(64), nullable=True))

    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        batch_op.add_column(
            sa.Column("requires_isolation", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch_op.add_column(sa.Column("isolation_reasons", sa.JSON(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        batch_op.drop_column("isolation_reasons")
        batch_op.drop_column("requires_isolation")

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_column("finding_code")
        batch_op.drop_column("csa_action_reference")
        batch_op.drop_column("threat_vector")
