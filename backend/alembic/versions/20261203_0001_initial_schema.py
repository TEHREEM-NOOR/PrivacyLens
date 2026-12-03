"""Initial PRIVACYLENS PostgreSQL schema (all core and planned platform tables).

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-03 00:28:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("hashed_password", sa.String(length=512), nullable=False),
        sa.Column("full_name", sa.String(length=120), nullable=False),
        sa.Column("role", sa.String(length=32), server_default="user", nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default="true", nullable=False),
        sa.Column("retention_days", sa.Integer(), server_default="90", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
    )
    op.create_index(op.f("ix_users_email"), "users", ["email"], unique=True)

    op.create_table(
        "tracker_domains",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("company", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("known_purpose", sa.Text(), nullable=False),
        sa.Column("related_domains", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_source", sa.String(length=255), nullable=False),
        sa.Column("source_reliability", sa.String(length=32), nullable=False),
        sa.Column("last_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "source_reliability IN ('high', 'medium', 'low')",
            name=op.f("ck_tracker_domains_valid_tracker_source_reliability"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tracker_domains")),
    )
    op.create_index(op.f("ix_tracker_domains_category"), "tracker_domains", ["category"], unique=False)
    op.create_index(op.f("ix_tracker_domains_domain"), "tracker_domains", ["domain"], unique=True)

    op.create_table(
        "revoked_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("jti", sa.String(length=64), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_type", sa.String(length=16), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_revoked_tokens_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_revoked_tokens")),
    )
    op.create_index(op.f("ix_revoked_tokens_jti"), "revoked_tokens", ["jti"], unique=True)
    op.create_index(op.f("ix_revoked_tokens_user_id"), "revoked_tokens", ["user_id"], unique=False)
    op.create_index("ix_revoked_tokens_expires_at", "revoked_tokens", ["expires_at"], unique=False)

    op.create_table(
        "user_consents",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("granted", sa.Boolean(), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint(
            "category IN ('BROWSER_DATA_SYNC', 'EXTERNAL_AI_PROCESSING', 'OPTIONAL_ANALYTICS', 'OPTIONAL_DATA_COLLECTION')",
            name=op.f("ck_user_consents_valid_consent_category"),
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_user_consents_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_consents")),
        sa.UniqueConstraint("user_id", "category", name="uq_user_consents_user_category"),
    )
    op.create_index(op.f("ix_user_consents_user_id"), "user_consents", ["user_id"], unique=False)

    op.create_table(
        "user_consent_history",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("granted", sa.Boolean(), nullable=False),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("purpose", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_user_consent_history_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_consent_history")),
    )
    op.create_index("ix_user_consent_history_user_category", "user_consent_history", ["user_id", "category"], unique=False)

    op.create_table(
        "websites",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("normalized_origin", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_websites_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_websites")),
        sa.UniqueConstraint("user_id", "normalized_origin", name="uq_websites_user_origin"),
    )
    op.create_index(op.f("ix_websites_domain"), "websites", ["domain"], unique=False)
    op.create_index("ix_websites_user_domain", "websites", ["user_id", "domain"], unique=False)
    op.create_index(op.f("ix_websites_user_id"), "websites", ["user_id"], unique=False)

    op.create_table(
        "mobile_applications",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("app_name", sa.String(length=255), nullable=True),
        sa.Column("platform", sa.String(length=32), server_default="ANDROID", nullable=False),
        sa.Column("version_name", sa.String(length=64), nullable=True),
        sa.Column("version_code", sa.Integer(), nullable=True),
        sa.Column("min_sdk", sa.Integer(), nullable=True),
        sa.Column("target_sdk", sa.Integer(), nullable=True),
        sa.Column("sha256_hash", sa.String(length=64), nullable=True),
        sa.Column("file_size_bytes", sa.BigInteger(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_mobile_applications_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_mobile_applications")),
    )
    op.create_index(op.f("ix_mobile_applications_package_name"), "mobile_applications", ["package_name"], unique=False)
    op.create_index(op.f("ix_mobile_applications_sha256_hash"), "mobile_applications", ["sha256_hash"], unique=False)
    op.create_index(op.f("ix_mobile_applications_user_id"), "mobile_applications", ["user_id"], unique=False)
    op.create_index("ix_mobile_apps_user_package", "mobile_applications", ["user_id", "package_name"], unique=False)

    op.create_table(
        "scans",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary_metrics", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("target_type IN ('WEBSITE', 'MOBILE_APPLICATION')", name=op.f("ck_scans_valid_scan_target_type")),
        sa.CheckConstraint("status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED', 'BLOCKED')", name=op.f("ck_scans_valid_scan_status")),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_scans_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scans")),
    )
    op.create_index(op.f("ix_scans_target_id"), "scans", ["target_id"], unique=False)
    op.create_index("ix_scans_user_created", "scans", ["user_id", "created_at"], unique=False)
    op.create_index(op.f("ix_scans_user_id"), "scans", ["user_id"], unique=False)

    op.create_table(
        "evidence_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("platform", sa.String(length=32), nullable=False),
        sa.Column("evidence_category", sa.String(length=64), nullable=False),
        sa.Column("evidence_type", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("observed_value", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("normalized_value", sa.String(length=512), nullable=False),
        sa.Column("source", sa.String(length=128), nullable=False),
        sa.Column("source_reference", sa.String(length=1024), nullable=False),
        sa.Column("detection_method", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("additional_metadata", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint("target_type IN ('WEBSITE', 'MOBILE_APPLICATION')", name=op.f("ck_evidence_records_valid_evidence_target_type")),
        sa.CheckConstraint("platform IN ('WEB', 'BROWSER', 'ANDROID', 'IOS', 'UNKNOWN')", name=op.f("ck_evidence_records_valid_evidence_platform")),
        sa.CheckConstraint("evidence_type IN ('OBSERVED', 'DECLARED', 'INFERRED', 'UNKNOWN')", name=op.f("ck_evidence_records_valid_evidence_type")),
        sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name=op.f("ck_evidence_records_valid_evidence_confidence")),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_evidence_records_scan_id_scans"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_evidence_records_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_evidence_records")),
    )
    op.create_index(op.f("ix_evidence_records_evidence_category"), "evidence_records", ["evidence_category"], unique=False)
    op.create_index(op.f("ix_evidence_records_evidence_type"), "evidence_records", ["evidence_type"], unique=False)
    op.create_index(op.f("ix_evidence_records_normalized_value"), "evidence_records", ["normalized_value"], unique=False)
    op.create_index(op.f("ix_evidence_records_scan_id"), "evidence_records", ["scan_id"], unique=False)
    op.create_index(op.f("ix_evidence_records_target_id"), "evidence_records", ["target_id"], unique=False)
    op.create_index(op.f("ix_evidence_records_user_id"), "evidence_records", ["user_id"], unique=False)
    op.create_index("ix_evidence_user_target_created", "evidence_records", ["user_id", "target_type", "target_id", "created_at"], unique=False)
    op.create_index("ix_evidence_user_type_category", "evidence_records", ["user_id", "evidence_type", "evidence_category"], unique=False)

    op.create_table(
        "cookies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("website_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("tracker_domain_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("path", sa.String(length=512), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_secure", sa.Boolean(), nullable=False),
        sa.Column("is_http_only", sa.Boolean(), nullable=False),
        sa.Column("same_site", sa.String(length=32), nullable=True),
        sa.Column("party_type", sa.String(length=32), nullable=False),
        sa.Column("persistence_type", sa.String(length=32), nullable=False),
        sa.Column("known_provider", sa.String(length=255), nullable=True),
        sa.Column("purpose", sa.Text(), nullable=True),
        sa.Column("classification_basis", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_cookies_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tracker_domain_id"], ["tracker_domains.id"], name=op.f("fk_cookies_tracker_domain_id_tracker_domains"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_cookies_user_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], name=op.f("fk_cookies_website_id_websites"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cookies")),
    )
    op.create_index(op.f("ix_cookies_domain"), "cookies", ["domain"], unique=False)
    op.create_index(op.f("ix_cookies_scan_id"), "cookies", ["scan_id"], unique=False)
    op.create_index(op.f("ix_cookies_user_id"), "cookies", ["user_id"], unique=False)
    op.create_index(op.f("ix_cookies_website_id"), "cookies", ["website_id"], unique=False)

    op.create_table(
        "storage_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("website_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("storage_type", sa.String(length=32), nullable=False),
        sa.Column("origin", sa.String(length=512), nullable=False),
        sa.Column("key_name", sa.String(length=512), nullable=False),
        sa.Column("value_length", sa.Integer(), nullable=False),
        sa.Column("value_classification", sa.String(length=64), nullable=False),
        sa.Column("is_accessible", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_storage_records_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_storage_records_user_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], name=op.f("fk_storage_records_website_id_websites"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_storage_records")),
    )
    op.create_index(op.f("ix_storage_records_scan_id"), "storage_records", ["scan_id"], unique=False)
    op.create_index(op.f("ix_storage_records_user_id"), "storage_records", ["user_id"], unique=False)
    op.create_index(op.f("ix_storage_records_website_id"), "storage_records", ["website_id"], unique=False)

    op.create_table(
        "network_observations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("website_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("tracker_domain_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("request_url", sa.String(length=2048), nullable=False),
        sa.Column("destination_domain", sa.String(length=255), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("http_method", sa.String(length=16), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("is_third_party", sa.Boolean(), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["mobile_app_id"], ["mobile_applications.id"], name=op.f("fk_network_observations_mobile_app_id_mobile_applications"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_network_observations_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["tracker_domain_id"], ["tracker_domains.id"], name=op.f("fk_network_observations_tracker_domain_id_tracker_domains"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_network_observations_user_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], name=op.f("fk_network_observations_website_id_websites"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_network_observations")),
    )
    op.create_index(op.f("ix_network_observations_destination_domain"), "network_observations", ["destination_domain"], unique=False)
    op.create_index(op.f("ix_network_observations_mobile_app_id"), "network_observations", ["mobile_app_id"], unique=False)
    op.create_index(op.f("ix_network_observations_scan_id"), "network_observations", ["scan_id"], unique=False)
    op.create_index("ix_network_observations_user_domain", "network_observations", ["user_id", "destination_domain"], unique=False)
    op.create_index(op.f("ix_network_observations_user_id"), "network_observations", ["user_id"], unique=False)
    op.create_index(op.f("ix_network_observations_website_id"), "network_observations", ["website_id"], unique=False)

    op.create_table(
        "application_permissions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("permission_name", sa.String(length=255), nullable=False),
        sa.Column("protection_level", sa.String(length=32), nullable=False),
        sa.Column("requires_runtime_approval", sa.Boolean(), nullable=False),
        sa.Column("meaning", sa.Text(), nullable=False),
        sa.Column("legitimate_purpose", sa.Text(), nullable=False),
        sa.Column("privacy_implications", sa.Text(), nullable=False),
        sa.Column("evidence_status", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["mobile_app_id"], ["mobile_applications.id"], name=op.f("fk_application_permissions_mobile_app_id_mobile_applications"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_application_permissions_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_application_permissions_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_application_permissions")),
    )
    op.create_index(op.f("ix_application_permissions_mobile_app_id"), "application_permissions", ["mobile_app_id"], unique=False)
    op.create_index(op.f("ix_application_permissions_permission_name"), "application_permissions", ["permission_name"], unique=False)
    op.create_index(op.f("ix_application_permissions_scan_id"), "application_permissions", ["scan_id"], unique=False)
    op.create_index(op.f("ix_application_permissions_user_id"), "application_permissions", ["user_id"], unique=False)

    op.create_table(
        "sdk_records",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sdk_name", sa.String(length=255), nullable=False),
        sa.Column("package_prefix", sa.String(length=255), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("sdk_category", sa.String(length=64), nullable=False),
        sa.Column("detection_evidence", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("evidence_status", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["mobile_app_id"], ["mobile_applications.id"], name=op.f("fk_sdk_records_mobile_app_id_mobile_applications"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_sdk_records_scan_id_scans"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_sdk_records_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sdk_records")),
    )
    op.create_index(op.f("ix_sdk_records_mobile_app_id"), "sdk_records", ["mobile_app_id"], unique=False)
    op.create_index(op.f("ix_sdk_records_scan_id"), "sdk_records", ["scan_id"], unique=False)
    op.create_index(op.f("ix_sdk_records_user_id"), "sdk_records", ["user_id"], unique=False)

    op.create_table(
        "privacy_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("website_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("mobile_app_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("source_url", sa.String(length=2048), nullable=True),
        sa.Column("document_title", sa.String(length=512), nullable=False),
        sa.Column("raw_text", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("word_count", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.ForeignKeyConstraint(["mobile_app_id"], ["mobile_applications.id"], name=op.f("fk_privacy_policies_mobile_app_id_mobile_applications"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_privacy_policies_user_id_users"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["website_id"], ["websites.id"], name=op.f("fk_privacy_policies_website_id_websites"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_privacy_policies")),
    )
    op.create_index(op.f("ix_privacy_policies_content_sha256"), "privacy_policies", ["content_sha256"], unique=False)
    op.create_index(op.f("ix_privacy_policies_mobile_app_id"), "privacy_policies", ["mobile_app_id"], unique=False)
    op.create_index(op.f("ix_privacy_policies_user_id"), "privacy_policies", ["user_id"], unique=False)
    op.create_index(op.f("ix_privacy_policies_website_id"), "privacy_policies", ["website_id"], unique=False)

    op.create_table(
        "policy_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("supporting_text", sa.Text(), nullable=False),
        sa.Column("source_location", sa.String(length=255), nullable=False),
        sa.Column("classification", sa.String(length=64), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("detection_method", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name=op.f("ck_policy_findings_valid_policy_confidence")),
        sa.ForeignKeyConstraint(["policy_id"], ["privacy_policies.id"], name=op.f("fk_policy_findings_policy_id_privacy_policies"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_policy_findings_scan_id_scans"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_policy_findings_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_policy_findings")),
    )
    op.create_index(op.f("ix_policy_findings_category"), "policy_findings", ["category"], unique=False)
    op.create_index(op.f("ix_policy_findings_policy_id"), "policy_findings", ["policy_id"], unique=False)
    op.create_index(op.f("ix_policy_findings_user_id"), "policy_findings", ["user_id"], unique=False)

    op.create_table(
        "risk_assessments",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("exposure_level", sa.String(length=32), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("methodology_version", sa.String(length=32), nullable=False),
        sa.Column("factor_breakdown", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("limitations", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("score >= 0.0 AND score <= 100.0", name=op.f("ck_risk_assessments_valid_risk_score")),
        sa.CheckConstraint("exposure_level IN ('LOW', 'MODERATE', 'HIGH', 'INSUFFICIENT_EVIDENCE')", name=op.f("ck_risk_assessments_valid_exposure_level")),
        sa.ForeignKeyConstraint(["scan_id"], ["scans.id"], name=op.f("fk_risk_assessments_scan_id_scans"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_risk_assessments_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_risk_assessments")),
    )
    op.create_index(op.f("ix_risk_assessments_scan_id"), "risk_assessments", ["scan_id"], unique=False)
    op.create_index(op.f("ix_risk_assessments_target_id"), "risk_assessments", ["target_id"], unique=False)
    op.create_index(op.f("ix_risk_assessments_user_id"), "risk_assessments", ["user_id"], unique=False)

    op.create_table(
        "ml_predictions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("model_name", sa.String(length=128), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("task_type", sa.String(length=64), nullable=False),
        sa.Column("input_summary", sa.Text(), nullable=False),
        sa.Column("predicted_label", sa.String(length=128), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("feature_attributions", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("confidence >= 0.0 AND confidence <= 1.0", name=op.f("ck_ml_predictions_valid_ml_confidence")),
        sa.ForeignKeyConstraint(["evidence_id"], ["evidence_records.id"], name=op.f("fk_ml_predictions_evidence_id_evidence_records"), ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_ml_predictions_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ml_predictions")),
    )
    op.create_index(op.f("ix_ml_predictions_evidence_id"), "ml_predictions", ["evidence_id"], unique=False)
    op.create_index(op.f("ix_ml_predictions_target_id"), "ml_predictions", ["target_id"], unique=False)
    op.create_index(op.f("ix_ml_predictions_user_id"), "ml_predictions", ["user_id"], unique=False)

    op.create_table(
        "privacy_requests",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=True),
        sa.Column("target_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("provider_name", sa.String(length=255), nullable=False),
        sa.Column("provider_contact", sa.String(length=512), nullable=True),
        sa.Column("request_type", sa.String(length=48), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("generated_subject", sa.String(length=512), nullable=False),
        sa.Column("generated_body", sa.Text(), nullable=False),
        sa.Column("user_notes", sa.Text(), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.CheckConstraint("request_type IN ('DATA_DELETION', 'DATA_ACCESS', 'CONSENT_WITHDRAWAL')", name=op.f("ck_privacy_requests_valid_privacy_request_type")),
        sa.CheckConstraint("status IN ('DRAFT', 'READY', 'SUBMITTED', 'ACKNOWLEDGED', 'COMPLETED', 'REJECTED')", name=op.f("ck_privacy_requests_valid_privacy_request_status")),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], name=op.f("fk_privacy_requests_user_id_users"), ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_privacy_requests")),
    )
    op.create_index(op.f("ix_privacy_requests_user_id"), "privacy_requests", ["user_id"], unique=False)


def downgrade() -> None:
    op.drop_table("privacy_requests")
    op.drop_table("ml_predictions")
    op.drop_table("risk_assessments")
    op.drop_table("policy_findings")
    op.drop_table("privacy_policies")
    op.drop_table("sdk_records")
    op.drop_table("application_permissions")
    op.drop_table("network_observations")
    op.drop_table("storage_records")
    op.drop_table("cookies")
    op.drop_table("evidence_records")
    op.drop_table("scans")
    op.drop_table("mobile_applications")
    op.drop_table("websites")
    op.drop_table("user_consent_history")
    op.drop_table("user_consents")
    op.drop_table("revoked_tokens")
    op.drop_table("tracker_domains")
    op.drop_table("users")
