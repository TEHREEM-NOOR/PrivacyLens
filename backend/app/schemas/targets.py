"""Pydantic schemas for websites, mobile applications, and scan records."""

import uuid
from datetime import datetime
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator


class WebsiteCreate(BaseModel):
    """Register a website target under the authenticated user."""

    url: str = Field(min_length=4, max_length=2048)
    title: str | None = Field(default=None, max_length=512)

    @field_validator("url")
    @classmethod
    def validate_http_url(cls, value: str) -> str:
        cleaned = value.strip()
        parsed = urlparse(cleaned)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("Website URL must include a valid http:// or https:// scheme and host.")
        return cleaned


class WebsiteResponse(BaseModel):
    """Serialized website target."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    url: str
    domain: str
    normalized_origin: str
    title: str | None
    created_at: datetime
    updated_at: datetime


class MobileAppCreate(BaseModel):
    """Register a mobile application target under the authenticated user."""

    package_name: str = Field(min_length=3, max_length=255)
    app_name: str | None = Field(default=None, max_length=255)
    platform: str = Field(default="ANDROID", max_length=32)
    version_name: str | None = Field(default=None, max_length=64)
    version_code: int | None = Field(default=None, ge=1)

    @field_validator("package_name")
    @classmethod
    def clean_package(cls, value: str) -> str:
        cleaned = value.strip()
        if "." not in cleaned or " " in cleaned:
            raise ValueError("Package name must follow reverse-DNS format (e.g., com.example.app).")
        return cleaned


class MobileAppResponse(BaseModel):
    """Serialized mobile application target."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    package_name: str
    app_name: str | None
    platform: str
    version_name: str | None
    version_code: int | None
    min_sdk: int | None
    target_sdk: int | None
    sha256_hash: str | None
    file_size_bytes: int | None
    created_at: datetime
    updated_at: datetime


class ScanResponse(BaseModel):
    """Serialized scan record."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    target_type: str
    target_id: uuid.UUID
    scan_type: str
    status: str
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    summary_metrics: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    website_domain: str | None = None
    website_url: str | None = None
