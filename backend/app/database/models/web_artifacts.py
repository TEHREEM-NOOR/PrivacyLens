"""Observed website and browser artifact models (cookies, storage, network)."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Cookie(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Metadata for a cookie observed during a website or browser scan (no secret values stored)."""

    __tablename__ = "cookies"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    tracker_domain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tracker_domains.id", ondelete="SET NULL"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_secure: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    is_http_only: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    same_site: Mapped[str | None] = mapped_column(String(32), nullable=True)
    party_type: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    persistence_type: Mapped[str] = mapped_column(String(32), nullable=False, default="session")
    known_provider: Mapped[str | None] = mapped_column(String(255), nullable=True)
    purpose: Mapped[str | None] = mapped_column(Text, nullable=True)
    classification_basis: Mapped[str | None] = mapped_column(String(128), nullable=True)


class StorageRecord(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Metadata for accessible browser storage keys (localStorage / sessionStorage / IndexedDB)."""

    __tablename__ = "storage_records"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=False, index=True
    )
    storage_type: Mapped[str] = mapped_column(String(32), nullable=False)
    origin: Mapped[str] = mapped_column(String(512), nullable=False)
    key_name: Mapped[str] = mapped_column(String(512), nullable=False)
    value_length: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    value_classification: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")
    is_accessible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class NetworkObservation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Observed outbound network request metadata from web scans or consented monitoring."""

    __tablename__ = "network_observations"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    website_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("websites.id", ondelete="CASCADE"), nullable=True, index=True
    )
    mobile_app_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("mobile_applications.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    tracker_domain_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("tracker_domains.id", ondelete="SET NULL"), nullable=True
    )
    request_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    destination_domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False, default="other")
    http_method: Mapped[str] = mapped_column(String(16), nullable=False, default="GET")
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_third_party: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    party_type: Mapped[str | None] = mapped_column(String(32), nullable=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, default="unknown")

    __table_args__ = (
        Index("ix_network_observations_user_domain", "user_id", "destination_domain"),
    )
