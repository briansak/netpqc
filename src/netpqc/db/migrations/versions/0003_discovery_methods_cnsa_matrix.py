"""discovery methods, LLDP crawl, CNSA matrix

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-08 18:02:00.000000
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_TIERS = (
    "COMPLIANT_CNSA2",
    "TRANSITION_HYBRID_OR_MIXED",
    "LEGACY_CNSA1",
    "EXPOSED_NON_APPROVED",
    "UNKNOWN",
    "NOT_APPLICABLE",
)
_PILLARS = ("cnsa_approval", "ssh_kex", "https_kex", "host_key", "cert_key")


def upgrade() -> None:
    with op.batch_alter_table("hosts", schema=None) as batch_op:
        batch_op.alter_column(
            "address", existing_type=sa.String(length=64), type_=sa.String(length=255)
        )

    with op.batch_alter_table("scans", schema=None) as batch_op:
        batch_op.add_column(sa.Column("discovery_methods", sa.JSON(), nullable=True))
        batch_op.add_column(
            sa.Column("lldp_max_depth", sa.Integer(), server_default="0", nullable=False)
        )
        batch_op.add_column(
            sa.Column(
                "eval_standard",
                sa.Enum("CNSA_2_0", "NIST_PQC", name="evalstandard", native_enum=False, length=16),
                nullable=True,
            )
        )
        batch_op.add_column(sa.Column("crawl_allowlist", sa.JSON(), nullable=True))

    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        batch_op.add_column(sa.Column("discovery_methods", sa.JSON(), nullable=True))
        batch_op.add_column(sa.Column("discovered_via", sa.String(length=300), nullable=True))
        batch_op.add_column(sa.Column("depth", sa.Integer(), server_default="0", nullable=False))
        batch_op.add_column(
            sa.Column(
                "cnsa_status",
                sa.Enum(*_TIERS, name="cnsatier", native_enum=False, length=32),
                nullable=True,
            )
        )
        batch_op.add_column(sa.Column("matrix", sa.JSON(), nullable=True))

    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.add_column(sa.Column("source", sa.String(length=64), nullable=True))
        batch_op.add_column(
            sa.Column(
                "matrix_pillar",
                sa.Enum(*_PILLARS, name="matrixpillar", native_enum=False, length=32),
                nullable=True,
            )
        )


def downgrade() -> None:
    with op.batch_alter_table("findings", schema=None) as batch_op:
        batch_op.drop_column("matrix_pillar")
        batch_op.drop_column("source")

    with op.batch_alter_table("scan_hosts", schema=None) as batch_op:
        for column in ("matrix", "cnsa_status", "depth", "discovered_via", "discovery_methods"):
            batch_op.drop_column(column)

    with op.batch_alter_table("scans", schema=None) as batch_op:
        for column in ("crawl_allowlist", "eval_standard", "lldp_max_depth", "discovery_methods"):
            batch_op.drop_column(column)

    with op.batch_alter_table("hosts", schema=None) as batch_op:
        batch_op.alter_column(
            "address", existing_type=sa.String(length=255), type_=sa.String(length=64)
        )
