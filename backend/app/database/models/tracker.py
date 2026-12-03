"""Third-party tracker intelligence domain registry model."""

from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class TrackerDomain(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Curated tracker domain intelligence record."""

    __tablename__ = "tracker_domains"

    domain: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    company: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    known_purpose: Mapped[str] = mapped_column(Text, nullable=False)
    related_domains: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list)
    evidence_source: Mapped[str] = mapped_column(String(255), nullable=False)
    source_reliability: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "source_reliability IN ('high', 'medium', 'low')",
            name="valid_tracker_source_reliability",
        ),
    )
