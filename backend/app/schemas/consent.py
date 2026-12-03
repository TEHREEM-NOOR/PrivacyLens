"""Pydantic schemas for user consent preferences and history."""

import uuid
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class ConsentCategory(str, Enum):
    """Supported explicit user consent categories (all denied by default)."""

    BROWSER_DATA_SYNC = "BROWSER_DATA_SYNC"
    EXTERNAL_AI_PROCESSING = "EXTERNAL_AI_PROCESSING"
    OPTIONAL_ANALYTICS = "OPTIONAL_ANALYTICS"
    OPTIONAL_DATA_COLLECTION = "OPTIONAL_DATA_COLLECTION"


CONSENT_CATEGORY_DEFAULTS: dict[ConsentCategory, str] = {
    ConsentCategory.BROWSER_DATA_SYNC: (
        "Allow the browser extension to sync active-tab cookie, storage, and third-party "
        "request observations to your PRIVACYLENS account."
    ),
    ConsentCategory.EXTERNAL_AI_PROCESSING: (
        "Allow selected privacy evidence and policy excerpts to be sent to a configured "
        "external LLM provider for natural-language explanation."
    ),
    ConsentCategory.OPTIONAL_ANALYTICS: (
        "Allow optional local usage diagnostics inside your PRIVACYLENS workspace."
    ),
    ConsentCategory.OPTIONAL_DATA_COLLECTION: (
        "Allow optional extended telemetry metadata retention beyond basic scan records."
    ),
}


class ConsentUpdateRequest(BaseModel):
    """Update a user's consent decision for a specific category."""

    granted: bool
    policy_version: str = Field(default="1.0", min_length=1, max_length=32)
    purpose: str | None = Field(default=None, max_length=1000)


class ConsentResponse(BaseModel):
    """Current consent preference for a category."""

    model_config = ConfigDict(from_attributes=True)

    category: ConsentCategory
    granted: bool
    policy_version: str
    purpose: str
    decided_at: datetime | None = None


class ConsentHistoryResponse(BaseModel):
    """Immutable historical consent event."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    category: ConsentCategory
    granted: bool
    policy_version: str
    purpose: str
    recorded_at: datetime
