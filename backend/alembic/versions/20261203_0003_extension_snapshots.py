"""Extension snapshot tables for browser-observed metadata.

Revision ID: 0003_extension_snapshots
Revises: 0002_scan_result_fields
Create Date: 2026-12-03 11:30:00

Extension inspections are not Playwright scans. Resource timing does not
include an HTTP method, so these rows are not network_observations either.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_extension_snapshots"
down_revision: Union[str, Sequence[str], None] = "0002_scan_result_fields"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_COUNTS = (
    "first_party_resources >= 0 AND third_party_resources >= 0 "
    "AND omitted_resources >= 0 AND duplicate_resources >= 0 "
    "AND third_party_origins >= 0"
)


def upgrade() -> None:
    op.create_table(
        "extension_snapshots",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("website_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("client_snapshot_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("page_url", sa.String(length=2048), nullable=False),
        sa.Column("page_title", sa.String(length=200), server_default="", nullable=False),
        sa.Column("page_origin", sa.String(length=512), nullable=False),
        sa.Column("inspected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_party_resources", sa.Integer(), server_default="0", nullable=False),
        sa.Column("third_party_resources", sa.Integer(), server_default="0", nullable=False),
        sa.Column("omitted_resources", sa.Integer(), server_default="0", nullable=False),
        sa.Column("duplicate_resources", sa.Integer(), server_default="0", nullable=False),
        sa.Column("third_party_origins", sa.Integer(), server_default="0", nullable=False),
        sa.Column("status", sa.String(length=32), server_default="accepted", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("status IN ('accepted')", name=op.f("ck_extension_snapshots_valid_snapshot_status")),
        sa.CheckConstraint(_COUNTS, name=op.f("ck_extension_snapshots_nonnegative_counts")),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_extension_snapshots_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["website_id"],
            ["websites.id"],
            name=op.f("fk_extension_snapshots_website_id_websites"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_extension_snapshots")),
        sa.UniqueConstraint(
            "user_id",
            "client_snapshot_id",
            name=op.f("uq_extension_snapshots_user_client"),
        ),
    )
    op.create_index(
        op.f("ix_extension_snapshots_user_id"),
        "extension_snapshots",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_extension_snapshots_user_inspected",
        "extension_snapshots",
        ["user_id", "inspected_at"],
        unique=False,
    )
    op.create_index(
        "ix_extension_snapshots_website_id",
        "extension_snapshots",
        ["website_id"],
        unique=False,
    )

    op.create_table(
        "extension_snapshot_resources",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("snapshot_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("origin", sa.String(length=512), nullable=False),
        sa.Column("sanitized_url", sa.String(length=2048), nullable=False),
        sa.Column("party", sa.String(length=16), nullable=False),
        sa.CheckConstraint(
            "party IN ('first_party', 'third_party')",
            name=op.f("ck_extension_snapshot_resources_valid_party"),
        ),
        sa.ForeignKeyConstraint(
            ["snapshot_id"],
            ["extension_snapshots.id"],
            name=op.f("fk_extension_snapshot_resources_snapshot_id_extension_snapshots"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_extension_snapshot_resources_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_extension_snapshot_resources")),
        sa.UniqueConstraint(
            "snapshot_id",
            "sanitized_url",
            name=op.f("uq_extension_snapshot_resources_url"),
        ),
    )
    op.create_index(
        op.f("ix_extension_snapshot_resources_snapshot_id"),
        "extension_snapshot_resources",
        ["snapshot_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_extension_snapshot_resources_user_id"),
        "extension_snapshot_resources",
        ["user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_extension_snapshot_resources_user_id"), table_name="extension_snapshot_resources")
    op.drop_index(op.f("ix_extension_snapshot_resources_snapshot_id"), table_name="extension_snapshot_resources")
    op.drop_table("extension_snapshot_resources")
    op.drop_index("ix_extension_snapshots_website_id", table_name="extension_snapshots")
    op.drop_index("ix_extension_snapshots_user_inspected", table_name="extension_snapshots")
    op.drop_index(op.f("ix_extension_snapshots_user_id"), table_name="extension_snapshots")
    op.drop_table("extension_snapshots")
