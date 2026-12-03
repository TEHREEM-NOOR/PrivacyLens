"""User privacy rights request generator and status tracking model."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class PrivacyRequest(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Generated data deletion, access, or consent withdrawal request tracked by the user."""

    __tablename__ = "privacy_requests"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    target_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    target_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    provider_name: Mapped[str] = mapped_column(String(255), nullable=False)
    provider_contact: Mapped[str | None] = mapped_column(String(512), nullable=True)
    request_type: Mapped[str] = mapped_column(String(48), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="DRAFT")
    generated_subject: Mapped[str] = mapped_column(String(512), nullable=False)
    generated_body: Mapped[str] = mapped_column(Text, nullable=False)
    user_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "request_type IN ('DATA_DELETION', 'DATA_ACCESS', 'CONSENT_WITHDRAWAL')",
            name="valid_privacy_request_type",
        ),
        CheckConstraint(
            "status IN ('DRAFT', 'READY', 'SUBMITTED', 'ACKNOWLEDGED', 'COMPLETED', 'REJECTED')",
            name="valid_privacy_request_status",
        ),
    )
