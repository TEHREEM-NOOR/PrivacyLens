"""Browser-extension snapshot records.

These tables exist because a Playwright `scans` row would count as a server
scan on the dashboard and `network_observations.http_method` would have to
invent a method the resource-timing buffer did not provide. A snapshot is
metadata the browser already observed. It is not a server-side navigation.
"""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class ExtensionSnapshot(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One user-triggered extension inspection stored for that user."""

    __tablename__ = "extension_snapshots"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    website_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("websites.id", ondelete="CASCADE"),
        nullable=False,
    )
    client_snapshot_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    page_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    page_title: Mapped[str] = mapped_column(String(200), nullable=False, default="", server_default="")
    page_origin: Mapped[str] = mapped_column(String(512), nullable=False)
    inspected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    first_party_resources: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    third_party_resources: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    omitted_resources: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    duplicate_resources: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    third_party_origins: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="accepted", server_default="accepted"
    )

    resources: Mapped[list["ExtensionSnapshotResource"]] = relationship(
        back_populates="snapshot",
        cascade="all, delete-orphan",
    )

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "client_snapshot_id",
            name="uq_extension_snapshots_user_client",
        ),
        CheckConstraint("status IN ('accepted')", name="valid_snapshot_status"),
        CheckConstraint(
            "first_party_resources >= 0 AND third_party_resources >= 0 "
            "AND omitted_resources >= 0 AND duplicate_resources >= 0 "
            "AND third_party_origins >= 0",
            name="nonnegative_counts",
        ),
        Index("ix_extension_snapshots_user_inspected", "user_id", "inspected_at"),
        Index("ix_extension_snapshots_website_id", "website_id"),
    )


class ExtensionSnapshotResource(UUIDPrimaryKeyMixin, Base):
    """One sanitized resource URL observed during an extension inspection."""

    __tablename__ = "extension_snapshot_resources"

    snapshot_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("extension_snapshots.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    origin: Mapped[str] = mapped_column(String(512), nullable=False)
    sanitized_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    party: Mapped[str] = mapped_column(String(16), nullable=False)

    snapshot: Mapped[ExtensionSnapshot] = relationship(back_populates="resources")

    __table_args__ = (
        UniqueConstraint(
            "snapshot_id",
            "sanitized_url",
            name="uq_extension_snapshot_resources_url",
        ),
        CheckConstraint(
            "party IN ('first_party', 'third_party')",
            name="valid_party",
        ),
    )
