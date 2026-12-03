"""Health and non-sensitive system information endpoints."""

from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.database.session import check_database_health
from app.schemas.dashboard import HealthResponse, ModuleStatusItem, SystemInfoResponse

router = APIRouter(tags=["System"])


@router.get("/health", response_model=HealthResponse, summary="Service and PostgreSQL health check")
def get_health(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Report actual API and PostgreSQL connectivity status."""
    db_ok, db_status = check_database_health()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        database=db_status,
        version=settings.app_version,
    )


@router.get("/system/info", response_model=SystemInfoResponse, summary="Non-sensitive platform info")
def get_system_info(settings: Settings = Depends(get_settings)) -> SystemInfoResponse:
    """Expose non-sensitive platform capabilities and milestone status."""
    return SystemInfoResponse(
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.environment,
        api_prefix=settings.api_v1_prefix,
        modules=[
            ModuleStatusItem(module="core_platform", status="IMPLEMENTED", milestone="M1"),
            ModuleStatusItem(module="unified_evidence", status="IMPLEMENTED", milestone="M1"),
            ModuleStatusItem(module="consent_management", status="IMPLEMENTED", milestone="M1"),
            ModuleStatusItem(module="website_scanner", status="IMPLEMENTED", milestone="M2"),
            ModuleStatusItem(module="browser_extension", status="PLANNED", milestone="M3"),
            ModuleStatusItem(module="android_static_analyzer", status="PLANNED", milestone="M4"),
            ModuleStatusItem(module="privacy_policy_nlp", status="PLANNED", milestone="M5"),
            ModuleStatusItem(module="ml_intelligence_assistant", status="PLANNED", milestone="M6"),
            ModuleStatusItem(module="privacy_management", status="PLANNED", milestone="M7"),
            ModuleStatusItem(module="android_runtime_monitor", status="PLANNED", milestone="M8"),
        ],
    )
