"""Dashboard overview, system info, and health response schemas."""

from typing import Any

from pydantic import BaseModel

from app.evidence.schemas import EvidenceResponse


class HealthResponse(BaseModel):
    """Live service health check output."""

    status: str
    database: str
    version: str


class ModuleStatusItem(BaseModel):
    """Public capability status without internal configuration leaks."""

    module: str
    status: str
    milestone: str


class SystemInfoResponse(BaseModel):
    """Non-sensitive platform metadata and module readiness."""

    app_name: str
    version: str
    environment: str
    api_prefix: str
    modules: list[ModuleStatusItem]


class EvidenceTypeCounts(BaseModel):
    """Counts strictly grouped by epistemic evidence type."""

    OBSERVED: int = 0
    DECLARED: int = 0
    INFERRED: int = 0
    UNKNOWN: int = 0


class DashboardOverviewResponse(BaseModel):
    """Real database counts for the authenticated user's overview dashboard."""

    total_websites: int
    total_mobile_apps: int
    total_scans: int
    total_evidence_records: int
    evidence_by_type: EvidenceTypeCounts
    recent_evidence: list[EvidenceResponse]
    recent_scans: list[dict[str, Any]]
