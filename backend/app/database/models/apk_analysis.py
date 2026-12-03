"""Owned APK static-analysis history.

These rows are not website scans. ``application_permissions`` and
``sdk_records`` stay tied to ``scans`` and are not used here: those tables
require a scan id and cannot store an unknown runtime-approval state.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ApkAnalysis(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One synchronous static analysis of an uploaded APK. The file is not stored."""

    __tablename__ = "apk_analyses"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    mobile_app_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    coverage: Mapped[str] = mapped_column(String(32), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    application_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    version_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    min_sdk: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_sdk: Mapped[str | None] = mapped_column(String(32), nullable=True)
    permission_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    sdk_match_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    classes_examined: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    dex_status: Mapped[str] = mapped_column(String(32), nullable=False)
    dex_coverage: Mapped[str] = mapped_column(String(32), nullable=False)
    permission_catalog_version: Mapped[str] = mapped_column(String(32), nullable=False)
    sdk_catalog_version: Mapped[str] = mapped_column(String(32), nullable=False)
    warnings: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False, default=list)
    limitations: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    manifest_summary: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "status IN ('PENDING', 'RUNNING', 'COMPLETED', 'PARTIALLY_COMPLETED', 'FAILED', 'BLOCKED')",
            name="valid_apk_analysis_status",
        ),
        CheckConstraint(
            "coverage IN ('complete', 'partial', 'failed', 'not_available')",
            name="valid_apk_analysis_coverage",
        ),
        CheckConstraint(
            "permission_count >= 0 AND sdk_match_count >= 0 AND classes_examined >= 0 AND file_size_bytes >= 0",
            name="nonnegative_apk_analysis_counts",
        ),
        Index("ix_apk_analyses_user_created", "user_id", "created_at"),
    )


class ApkPermissionFinding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One manifest permission declaration for one APK analysis."""

    __tablename__ = "apk_permission_findings"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("apk_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mobile_app_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="SET NULL"),
        nullable=True,
    )
    permission_name: Mapped[str] = mapped_column(String(512), nullable=False)
    manifest_element: Mapped[str] = mapped_column(String(64), nullable=False)
    max_sdk_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    catalog_status: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    protection_level: Mapped[str | None] = mapped_column(String(32), nullable=True)
    privacy_relevance: Mapped[str | None] = mapped_column(Text, nullable=True)
    documentation_reference: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    catalog_version: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(16), nullable=False, default="DECLARED", server_default="DECLARED")
    runtime_grant: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_established", server_default="not_established"
    )
    runtime_use: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_established", server_default="not_established"
    )
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="SET NULL"),
        nullable=True,
    )

    __table_args__ = (
        CheckConstraint("catalog_status IN ('matched', 'unknown')", name="valid_permission_catalog_status"),
        CheckConstraint("evidence_type = 'DECLARED'", name="permission_finding_declared"),
        CheckConstraint(
            "runtime_grant = 'not_established' AND runtime_use = 'not_established'",
            name="permission_runtime_not_established",
        ),
    )


class ApkSdkFinding(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One SDK catalog match, or the single unclassified-code summary."""

    __tablename__ = "apk_sdk_findings"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("apk_analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mobile_app_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="SET NULL"),
        nullable=True,
    )
    finding_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    sdk_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    category: Mapped[str | None] = mapped_column(String(64), nullable=True)
    matched_prefixes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    supporting_classes: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    documentation_url: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    catalog_version: Mapped[str] = mapped_column(String(32), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(128), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    coverage: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(16), nullable=False)
    classes_examined: Mapped[int | None] = mapped_column(Integer, nullable=True)
    classes_unmatched: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("evidence_records.id", ondelete="SET NULL"),
        nullable=True,
    )

    __table_args__ = (
        CheckConstraint("finding_kind IN ('match', 'unclassified')", name="valid_sdk_finding_kind"),
        CheckConstraint("evidence_type IN ('INFERRED', 'UNKNOWN')", name="valid_sdk_finding_evidence"),
        CheckConstraint(
            "coverage IN ('complete', 'partial', 'failed', 'not_available')",
            name="valid_sdk_finding_coverage",
        ),
    )
