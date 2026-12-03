"""Target entities: websites and mobile applications owned by users."""

import uuid

from sqlalchemy import BigInteger, ForeignKey, Index, Integer, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Website(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Registered website target for privacy inspection."""

    __tablename__ = "websites"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    normalized_origin: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)

    user = relationship("User", back_populates="websites")

    __table_args__ = (
        UniqueConstraint("user_id", "normalized_origin", name="uq_websites_user_origin"),
        Index("ix_websites_user_domain", "user_id", "domain"),
    )


class MobileApplication(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """Registered Android/mobile application target for static or runtime analysis."""

    __tablename__ = "mobile_applications"

    user_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    app_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    platform: Mapped[str] = mapped_column(String(32), nullable=False, default="ANDROID", server_default="ANDROID")
    version_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    min_sdk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    target_sdk: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    file_size_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    user = relationship("User", back_populates="mobile_applications")

    __table_args__ = (
        Index("ix_mobile_apps_user_package", "user_id", "package_name"),
    )
