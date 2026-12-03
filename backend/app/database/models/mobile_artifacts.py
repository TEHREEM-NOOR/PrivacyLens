"""Android static analysis models (permissions and declared SDKs)."""

import uuid
from typing import Any

from sqlalchemy import Boolean, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ApplicationPermission(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Static permission declaration extracted from an Android application manifest."""

    __tablename__ = "application_permissions"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mobile_app_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    protection_level: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    requires_runtime_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    meaning: Mapped[str] = mapped_column(Text, nullable=False)
    legitimate_purpose: Mapped[str] = mapped_column(Text, nullable=False)
    privacy_implications: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="OBSERVED — STATIC DECLARATION"
    )


class SDKRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Third-party SDK indicator detected via static package/signature inspection."""

    __tablename__ = "sdk_records"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    mobile_app_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    sdk_name: Mapped[str] = mapped_column(String(255), nullable=False)
    package_prefix: Mapped[str] = mapped_column(String(255), nullable=False)
    vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)
    sdk_category: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    detection_evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)
    evidence_status: Mapped[str] = mapped_column(
        String(64), nullable=False, default="OBSERVED — STATIC DECLARATION"
    )
