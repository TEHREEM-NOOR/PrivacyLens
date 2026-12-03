"""Unified EvidenceRecord ORM model shared by all PRIVACYLENS collectors."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, Float, ForeignKey, Index, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, UUIDPrimaryKeyMixin


class EvidenceRecord(UUIDPrimaryKeyMixin, Base):
    """Canonical normalized privacy evidence record.

    Epistemic categories (`OBSERVED`, `DECLARED`, `INFERRED`, `UNKNOWN`) are
    strictly separated and never merged.
    """

    __tablename__ = "evidence_records"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    apk_analysis_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("apk_analyses.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False, index=True)
    platform: Mapped[str] = mapped_column(String(32), nullable=False)
    evidence_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    observed_value: Mapped[dict[str, Any] | list[Any] | str | None] = mapped_column(
        JSONB, nullable=True
    )
    normalized_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    source: Mapped[str] = mapped_column(String(128), nullable=False)
    source_reference: Mapped[str] = mapped_column(String(1024), nullable=False)
    detection_method: Mapped[str] = mapped_column(String(128), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    additional_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )

    user = relationship("User", back_populates="evidence_records")

    __table_args__ = (
        CheckConstraint(
            "target_type IN ('WEBSITE', 'MOBILE_APPLICATION')",
            name="valid_evidence_target_type",
        ),
        CheckConstraint(
            "platform IN ('WEB', 'BROWSER', 'ANDROID', 'IOS', 'UNKNOWN')",
            name="valid_evidence_platform",
        ),
        CheckConstraint(
            "evidence_type IN ('OBSERVED', 'DECLARED', 'INFERRED', 'UNKNOWN')",
            name="valid_evidence_type",
        ),
        CheckConstraint(
            "confidence >= 0.0 AND confidence <= 1.0",
            name="valid_evidence_confidence",
        ),
        Index(
            "ix_evidence_user_target_created",
            "user_id",
            "target_type",
            "target_id",
            "created_at",
        ),
        Index(
            "ix_evidence_user_type_category",
            "user_id",
            "evidence_type",
            "evidence_category",
        ),
    )
