"""User consent models with immutable history tracking."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

CONSENT_CATEGORIES = (
    "BROWSER_DATA_SYNC",
    "EXTERNAL_AI_PROCESSING",
    "OPTIONAL_ANALYTICS",
    "OPTIONAL_DATA_COLLECTION",
)


class UserConsent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Current user consent preference per consent category (default denied)."""

    __tablename__ = "user_consents"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False, default="1.0")
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    decided_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    user = relationship("User", back_populates="consents")

    __table_args__ = (
        UniqueConstraint("user_id", "category", name="uq_user_consents_user_category"),
        CheckConstraint(
            "category IN ('BROWSER_DATA_SYNC', 'EXTERNAL_AI_PROCESSING', 'OPTIONAL_ANALYTICS', 'OPTIONAL_DATA_COLLECTION')",
            name="valid_consent_category",
        ),
    )


class UserConsentHistory(UUIDPrimaryKeyMixin, Base):
    """Append-only audit trail of consent grants and revocations."""

    __tablename__ = "user_consent_history"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    granted: Mapped[bool] = mapped_column(Boolean, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    purpose: Mapped[str] = mapped_column(Text, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    __table_args__ = (
        Index("ix_user_consent_history_user_category", "user_id", "category"),
    )
