"""Request and response schemas for extension snapshot ingest.

The client cannot set the user, the consent decision, or an evidence
classification. Party and counts are computed on the server.
"""

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_SNAPSHOT_BODY_BYTES = 768 * 1024
MAX_RESOURCES = 300
MAX_PAGE_URL_LENGTH = 4096
MAX_RESOURCE_URL_LENGTH = 4096
MAX_PAGE_TITLE_LENGTH = 200


class SnapshotCreate(BaseModel):
    """Browser-observed page metadata from one extension inspection."""

    model_config = ConfigDict(extra="forbid")

    client_snapshot_id: uuid.UUID
    page_url: str = Field(min_length=1, max_length=MAX_PAGE_URL_LENGTH)
    page_title: str = Field(default="", max_length=MAX_PAGE_TITLE_LENGTH)
    inspected_at: datetime
    resource_urls: list[str] = Field(default_factory=list, max_length=MAX_RESOURCES)

    @field_validator("inspected_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("inspected_at must include a timezone.")
        return value

    @field_validator("page_title")
    @classmethod
    def normalize_title(cls, value: str) -> str:
        return value.strip()

    @field_validator("resource_urls")
    @classmethod
    def validate_resource_urls(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            if not isinstance(item, str):
                raise ValueError("Each resource URL must be a string.")
            candidate = item.strip()
            if not candidate or len(candidate) > MAX_RESOURCE_URL_LENGTH:
                raise ValueError(
                    "Each resource URL must be a non-empty address within the length limit."
                )
            cleaned.append(candidate)
        return cleaned


class SnapshotCounts(BaseModel):
    """Counts of what was stored, collapsed, or dropped."""

    first_party_resources: int
    third_party_resources: int
    omitted_resources: int
    duplicate_resources: int
    third_party_origins: int


class SnapshotAcceptedResponse(BaseModel):
    """Result of a snapshot submission. Rejected submissions are HTTP errors."""

    snapshot_id: uuid.UUID
    website_id: uuid.UUID
    status: Literal["accepted", "already_stored"]
    inspected_at: datetime
    page_origin: str
    counts: SnapshotCounts


class SnapshotResourceResponse(BaseModel):
    """One stored resource. The URL is sanitized and the party was recomputed."""

    origin: str
    sanitized_url: str
    party: Literal["first_party", "third_party"]


class SnapshotSummaryResponse(BaseModel):
    """History row. Resource URLs stay on the single-snapshot read."""

    snapshot_id: uuid.UUID
    page_title: str
    page_origin: str
    inspected_at: datetime
    first_party_resources: int
    third_party_resources: int


class SnapshotListResponse(BaseModel):
    """One page of the authenticated user's snapshots, newest first."""

    items: list[SnapshotSummaryResponse]
    total: int
    page: int
    page_size: int


class SnapshotDetailResponse(BaseModel):
    """Owner-only read of one stored snapshot."""

    snapshot_id: uuid.UUID
    website_id: uuid.UUID
    status: Literal["stored"]
    inspected_at: datetime
    page_origin: str
    page_title: str
    sanitized_page_url: str
    counts: SnapshotCounts
    resources: list[SnapshotResourceResponse]
