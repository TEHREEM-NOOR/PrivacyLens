"""Dashboard overview endpoint backed exclusively by real PostgreSQL counts."""

from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_user, get_dashboard_service
from app.database.models.user import User
from app.schemas.dashboard import DashboardOverviewResponse
from app.services.dashboard_service import DashboardService

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


@router.get(
    "/overview",
    response_model=DashboardOverviewResponse,
    summary="Get real database overview metrics for the authenticated user",
)
def get_dashboard_overview(
    current_user: User = Depends(get_current_user),
    service: DashboardService = Depends(get_dashboard_service),
) -> DashboardOverviewResponse:
    return service.get_overview(current_user.id)
