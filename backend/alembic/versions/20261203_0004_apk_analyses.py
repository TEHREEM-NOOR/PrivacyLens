"""APK analysis tables, separate from website scans.

Revision ID: 0004_apk_analyses
Revises: 0003_extension_snapshots
Create Date: 2026-12-03 15:40:00

``application_permissions`` and ``sdk_records`` are unchanged. They require
``scans.id``, and this revision does not insert APK work into ``scans``.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_apk_analyses"
down_revision: Union[str, Sequence[str], None] = "0003_extension_snapshots"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "apk_analyses",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("coverage", sa.String(length=32), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=True),
        sa.Column("application_name", sa.String(length=255), nullable=True),
        sa.Column("version_name", sa.String(length=64), nullable=True),
        sa.Column("version_code", sa.String(length=64), nullable=True),
        sa.Column("min_sdk", sa.String(length=32), nullable=True),
        sa.Column("target_sdk", sa.String(length=32), nullable=True),
        sa.Column("permission_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("sdk_match_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("classes_examined", sa.Integer(), server_default="0", nullable=False),
        sa.Column("dex_status", sa.String(length=32), nullable=False),
        sa.Column("dex_coverage", sa.String(length=32), nullable=False),
        sa.Column("permission_catalog_version", sa.String(length=32), nullable=False),
        sa.Column("sdk_catalog_version", sa.String(length=32), nullable=False),
        sa.Column("warnings", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("limitations", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("manifest_summary", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'BLOCKED')",
            name=op.f("ck_apk_analyses_valid_apk_analysis_status"),
        ),
        sa.CheckConstraint(
            "coverage IN ('complete', 'partial', 'failed', 'not_available')",
            name=op.f("ck_apk_analyses_valid_apk_analysis_coverage"),
        ),
        sa.CheckConstraint(
            "permission_count >= 0 AND sdk_match_count >= 0 AND classes_examined >= 0 AND file_size_bytes >= 0",
            name=op.f("ck_apk_analyses_nonnegative_apk_analysis_counts"),
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_apk_analyses_user_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["mobile_app_id"],
            ["mobile_applications.id"],
            name=op.f("fk_apk_analyses_mobile_app_id_mobile_applications"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_apk_analyses")),
    )
    op.create_index(op.f("ix_apk_analyses_user_id"), "apk_analyses", ["user_id"], unique=False)
    op.create_index(op.f("ix_apk_analyses_mobile_app_id"), "apk_analyses", ["mobile_app_id"], unique=False)
    op.create_index("ix_apk_analyses_user_created", "apk_analyses", ["user_id", "created_at"], unique=False)

    op.create_table(
        "apk_permission_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("permission_name", sa.String(length=512), nullable=False),
        sa.Column("manifest_element", sa.String(length=64), nullable=False),
        sa.Column("max_sdk_version", sa.String(length=64), nullable=True),
        sa.Column("catalog_status", sa.String(length=16), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("category", sa.String(length=64), nullable=True),
        sa.Column("protection_level", sa.String(length=32), nullable=True),
        sa.Column("privacy_relevance", sa.Text(), nullable=True),
        sa.Column("documentation_reference", sa.String(length=1024), nullable=True),
        sa.Column("catalog_version", sa.String(length=32), nullable=False),
        sa.Column("evidence_type", sa.String(length=16), server_default="DECLARED", nullable=False),
        sa.Column("runtime_grant", sa.String(length=32), server_default="not_established", nullable=False),
        sa.Column("runtime_use", sa.String(length=32), server_default="not_established", nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "catalog_status IN ('matched', 'unknown')",
            name=op.f("ck_apk_permission_findings_valid_permission_catalog_status"),
        ),
        sa.CheckConstraint(
            "evidence_type = 'DECLARED'",
            name=op.f("ck_apk_permission_findings_permission_finding_declared"),
        ),
        sa.CheckConstraint(
            "runtime_grant = 'not_established' AND runtime_use = 'not_established'",
            name=op.f("ck_apk_permission_findings_permission_runtime_not_established"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_apk_permission_findings_user_id_users"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["apk_analyses.id"],
            name=op.f("fk_apk_permission_findings_analysis_id_apk_analyses"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["mobile_app_id"],
            ["mobile_applications.id"],
            name=op.f("fk_apk_permission_findings_mobile_app_id_mobile_applications"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_records.id"],
            name=op.f("fk_apk_permission_findings_evidence_id_evidence_records"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_apk_permission_findings")),
    )
    op.create_index(op.f("ix_apk_permission_findings_user_id"), "apk_permission_findings", ["user_id"], unique=False)
    op.create_index(
        op.f("ix_apk_permission_findings_analysis_id"), "apk_permission_findings", ["analysis_id"], unique=False
    )

    op.create_table(
        "apk_sdk_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("finding_kind", sa.String(length=16), nullable=False),
        sa.Column("sdk_id", sa.String(length=64), nullable=True),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("category", sa.String(length=64), nullable=True),
        sa.Column("matched_prefixes", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("supporting_classes", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'[]'::jsonb"), nullable=False),
        sa.Column("documentation_url", sa.String(length=1024), nullable=True),
        sa.Column("catalog_version", sa.String(length=32), nullable=False),
        sa.Column("detection_method", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("coverage", sa.String(length=32), nullable=False),
        sa.Column("evidence_type", sa.String(length=16), nullable=False),
        sa.Column("classes_examined", sa.Integer(), nullable=True),
        sa.Column("classes_unmatched", sa.Integer(), nullable=True),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "finding_kind IN ('match', 'unclassified')",
            name=op.f("ck_apk_sdk_findings_valid_sdk_finding_kind"),
        ),
        sa.CheckConstraint(
            "evidence_type IN ('INFERRED', 'UNKNOWN')",
            name=op.f("ck_apk_sdk_findings_valid_sdk_finding_evidence"),
        ),
        sa.CheckConstraint(
            "coverage IN ('complete', 'partial', 'failed', 'not_available')",
            name=op.f("ck_apk_sdk_findings_valid_sdk_finding_coverage"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_apk_sdk_findings_user_id_users"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["apk_analyses.id"],
            name=op.f("fk_apk_sdk_findings_analysis_id_apk_analyses"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["mobile_app_id"],
            ["mobile_applications.id"],
            name=op.f("fk_apk_sdk_findings_mobile_app_id_mobile_applications"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence_records.id"],
            name=op.f("fk_apk_sdk_findings_evidence_id_evidence_records"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_apk_sdk_findings")),
    )
    op.create_index(op.f("ix_apk_sdk_findings_user_id"), "apk_sdk_findings", ["user_id"], unique=False)
    op.create_index(op.f("ix_apk_sdk_findings_analysis_id"), "apk_sdk_findings", ["analysis_id"], unique=False)

    op.add_column(
        "evidence_records",
        sa.Column("apk_analysis_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_index(op.f("ix_evidence_records_apk_analysis_id"), "evidence_records", ["apk_analysis_id"], unique=False)
    op.create_foreign_key(
        op.f("fk_evidence_records_apk_analysis_id_apk_analyses"),
        "evidence_records",
        "apk_analyses",
        ["apk_analysis_id"],
        ["id"],
        ondelete="CASCADE",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("fk_evidence_records_apk_analysis_id_apk_analyses"),
        "evidence_records",
        type_="foreignkey",
    )
    op.drop_index(op.f("ix_evidence_records_apk_analysis_id"), table_name="evidence_records")
    op.drop_column("evidence_records", "apk_analysis_id")
    op.drop_index(op.f("ix_apk_sdk_findings_analysis_id"), table_name="apk_sdk_findings")
    op.drop_index(op.f("ix_apk_sdk_findings_user_id"), table_name="apk_sdk_findings")
    op.drop_table("apk_sdk_findings")
    op.drop_index(op.f("ix_apk_permission_findings_analysis_id"), table_name="apk_permission_findings")
    op.drop_index(op.f("ix_apk_permission_findings_user_id"), table_name="apk_permission_findings")
    op.drop_table("apk_permission_findings")
    op.drop_index("ix_apk_analyses_user_created", table_name="apk_analyses")
    op.drop_index(op.f("ix_apk_analyses_mobile_app_id"), table_name="apk_analyses")
    op.drop_index(op.f("ix_apk_analyses_user_id"), table_name="apk_analyses")
    op.drop_table("apk_analyses")
