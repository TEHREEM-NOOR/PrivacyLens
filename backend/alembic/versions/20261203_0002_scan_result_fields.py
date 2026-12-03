"""Scan partial status and nullable observation fields.

Revision ID: 0002_scan_result_fields
Revises: 0001_initial_schema
Create Date: 2026-12-03 02:20:00
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_scan_result_fields"
down_revision: Union[str, Sequence[str], None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_SCAN_STATUS = (
    "status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'BLOCKED')"
)
_PREVIOUS_SCAN_STATUS = "status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'BLOCKED')"


def upgrade() -> None:
    op.drop_constraint(op.f("ck_scans_valid_scan_status"), "scans", type_="check")
    op.create_check_constraint(op.f("ck_scans_valid_scan_status"), "scans", _SCAN_STATUS)
    op.alter_column("cookies", "path", existing_type=sa.String(length=512), nullable=True)
    op.alter_column("cookies", "is_secure", existing_type=sa.Boolean(), nullable=True)
    op.alter_column("cookies", "is_http_only", existing_type=sa.Boolean(), nullable=True)
    op.add_column(
        "network_observations",
        sa.Column("party_type", sa.String(length=32), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("network_observations", "party_type")
    op.alter_column(
        "cookies",
        "is_http_only",
        existing_type=sa.Boolean(),
        nullable=False,
        server_default=sa.false(),
    )
    op.alter_column(
        "cookies",
        "is_secure",
        existing_type=sa.Boolean(),
        nullable=False,
        server_default=sa.false(),
    )
    op.alter_column(
        "cookies",
        "path",
        existing_type=sa.String(length=512),
        nullable=False,
        server_default="/",
    )
    op.drop_constraint(op.f("ck_scans_valid_scan_status"), "scans", type_="check")
    op.create_check_constraint(op.f("ck_scans_valid_scan_status"), "scans", _PREVIOUS_SCAN_STATUS)
