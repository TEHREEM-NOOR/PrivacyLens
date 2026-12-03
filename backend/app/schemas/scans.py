"""Request and response schemas for website scans and stored observations."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class WebsiteScanCreate(BaseModel):
    """URL submitted by the authenticated user. Ownership is not accepted from the body."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=4, max_length=2048)


class CookieObservationResponse(BaseModel):
    """Stored cookie metadata. A null flag means the browser did not report it."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    website_id: uuid.UUID
    name: str
    domain: str
    path: str | None
    expires_at: datetime | None
    is_secure: bool | None
    is_http_only: bool | None
    same_site: str | None
    party_type: str
    persistence_type: str
    known_provider: str | None
    purpose: str | None
    classification_basis: str | None


class StorageObservationResponse(BaseModel):
    """Stored browser-storage key metadata. Values are not included."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    website_id: uuid.UUID
    storage_type: str
    origin: str
    key_name: str
    value_length: int
    value_classification: str
    is_accessible: bool


class NetworkObservationResponse(BaseModel):
    """Stored request metadata. ``is_third_party`` is true only for an observed third party."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    website_id: uuid.UUID | None
    request_url: str
    destination_domain: str
    resource_type: str
    http_method: str
    status_code: int | None
    is_third_party: bool
    party_type: str | None
    category: str


class TrackerAssessmentResponse(BaseModel):
    """One dataset assessment stored as evidence. Unknown stays unknown."""

    id: uuid.UUID
    evidence_type: str
    classification_status: str
    observed_hostname: str | None
    normalized_hostname: str | None
    observation_type: str | None
    party_type: str | None
    matched_provider: str | None
    matched_category: str | None
    detection_method: str
    confidence: float
    confidence_basis: str | None
    dataset_version: str | None
    source_reference: str
    observation_reference: str | None
    observed_at: datetime
    personal_data_transmission: str
    malicious_assessment: str


class PaginatedResponse(BaseModel):
    items: list[Any]
    total: int
    page: int
    page_size: int
