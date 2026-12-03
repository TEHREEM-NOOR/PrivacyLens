"""Pydantic schemas and enums for the Unified Evidence Architecture."""

import uuid
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.evidence.validation import sanitize_evidence_payload, validate_evidence_consistency


class TargetType(str, Enum):
    """Supported privacy analysis target entity types."""

    WEBSITE = "WEBSITE"
    MOBILE_APPLICATION = "MOBILE_APPLICATION"


class Platform(str, Enum):
    """Supported evidence collection platforms."""

    WEB = "WEB"
    BROWSER = "BROWSER"
    ANDROID = "ANDROID"
    IOS = "IOS"
    UNKNOWN = "UNKNOWN"


class EvidenceType(str, Enum):
    """Epistemic classification of evidence — never merged."""

    OBSERVED = "OBSERVED"
    DECLARED = "DECLARED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class EvidenceCreate(BaseModel):
    """Input schema for creating a standardized evidence record."""

    scan_id: uuid.UUID | None = None
    target_type: TargetType
    target_id: uuid.UUID
    platform: Platform
    evidence_category: str = Field(min_length=2, max_length=64)
    evidence_type: EvidenceType
    title: str = Field(min_length=2, max_length=255)
    description: str = Field(min_length=2, max_length=4000)
    observed_value: dict[str, Any] | list[Any] | str | None = None
    normalized_value: str = Field(min_length=1, max_length=512)
    source: str = Field(min_length=2, max_length=128)
    source_reference: str = Field(min_length=1, max_length=1024)
    detection_method: str = Field(min_length=2, max_length=128)
    confidence: float = Field(ge=0.0, le=1.0)
    observed_at: datetime
    additional_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("evidence_category", "normalized_value", "source", "detection_method")
    @classmethod
    def strip_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field cannot be blank or whitespace only.")
        return cleaned

    @field_validator("observed_value", "additional_metadata")
    @classmethod
    def redact_sensitive_fields(cls, value: Any) -> Any:
        return sanitize_evidence_payload(value)

    @model_validator(mode="after")
    def check_epistemic_consistency(self) -> "EvidenceCreate":
        validate_evidence_consistency(
            evidence_type=self.evidence_type.value,
            detection_method=self.detection_method,
            confidence=self.confidence,
            source=self.source,
        )
        return self


class EvidenceResponse(BaseModel):
    """Serialized evidence record returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    scan_id: uuid.UUID | None
    target_type: TargetType
    target_id: uuid.UUID
    platform: Platform
    evidence_category: str
    evidence_type: EvidenceType
    title: str
    description: str
    observed_value: dict[str, Any] | list[Any] | str | None
    normalized_value: str
    source: str
    source_reference: str
    detection_method: str
    confidence: float
    observed_at: datetime
    created_at: datetime
    additional_metadata: dict[str, Any]


class PaginatedEvidenceResponse(BaseModel):
    """Paginated evidence query result."""

    items: list[EvidenceResponse]
    total: int
    page: int
    page_size: int


class EvidenceSummaryResponse(BaseModel):
    """Aggregated evidence counts strictly separated by evidence_type."""

    total: int
    by_evidence_type: dict[str, int]
    by_platform: dict[str, int]
    by_category: dict[str, int]
