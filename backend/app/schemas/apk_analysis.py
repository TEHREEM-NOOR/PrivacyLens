"""Response models for the APK analysis API."""

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AnalysisWarning(BaseModel):
    code: str
    message: str


class ApkAnalysisCreated(BaseModel):
    """Result returned after a synchronous upload."""

    id: uuid.UUID
    status: str
    package_name: str | None
    application_name: str | None
    version_name: str | None
    version_code: str | None
    sha256: str
    permission_count: int
    sdk_match_count: int
    coverage: str
    warnings: list[AnalysisWarning]


class ApkAnalysisListItem(BaseModel):
    id: uuid.UUID
    status: str
    package_name: str | None
    application_name: str | None
    version_name: str | None
    version_code: str | None
    created_at: datetime
    permission_count: int
    sdk_match_count: int
    coverage: str


class PaginatedApkAnalyses(BaseModel):
    items: list[ApkAnalysisListItem]
    total: int
    page: int
    page_size: int


class ApkAnalysisDetail(ApkAnalysisCreated):
    mobile_app_id: uuid.UUID | None
    file_size_bytes: int
    dex_status: str
    dex_coverage: str
    classes_examined: int
    permission_catalog_version: str
    sdk_catalog_version: str
    limitations: dict[str, str]
    manifest_summary: dict[str, Any]
    error_code: str | None
    error_message: str | None
    created_at: datetime
    completed_at: datetime
    unclassified_classes_examined: int | None = None
    unclassified_classes_unmatched: int | None = None


class PermissionFindingResponse(BaseModel):
    id: uuid.UUID
    permission_name: str
    manifest_element: str
    max_sdk_version: str | None
    catalog_status: str
    description: str | None
    category: str | None
    protection_level: str | None
    privacy_relevance: str | None
    documentation_reference: str | None
    catalog_version: str
    evidence_type: str
    runtime_grant: str
    runtime_use: str
    evidence_id: uuid.UUID | None


class PermissionFindingsResponse(BaseModel):
    items: list[PermissionFindingResponse]


class SdkFindingResponse(BaseModel):
    id: uuid.UUID
    sdk_id: str | None
    display_name: str
    vendor: str | None
    category: str | None
    matched_prefixes: list[str]
    supporting_classes: list[str]
    documentation_url: str | None
    catalog_version: str
    detection_method: str
    confidence: float
    coverage: str
    evidence_type: str
    evidence_id: uuid.UUID | None


class SdkFindingsResponse(BaseModel):
    items: list[SdkFindingResponse]


class AnalysisEvidenceItem(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    scan_id: uuid.UUID | None
    target_type: str
    target_id: uuid.UUID
    platform: str
    evidence_category: str
    evidence_type: str
    title: str
    description: str
    observed_value: dict[str, Any] | list[Any] | str | None
    normalized_value: str = Field(max_length=512)
    source: str
    source_reference: str
    detection_method: str
    confidence: float
    observed_at: datetime
    created_at: datetime
    additional_metadata: dict[str, Any]


class AnalysisEvidenceResponse(BaseModel):
    items: list[AnalysisEvidenceItem]
