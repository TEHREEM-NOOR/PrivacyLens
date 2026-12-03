"""User-owned mobile application target registry endpoints."""

import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel

from app.core.dependencies import get_current_user, get_target_service
from app.database.models.user import User
from app.schemas.targets import MobileAppCreate, MobileAppResponse
from app.services.target_service import TargetService

router = APIRouter(prefix="/mobile/apps", tags=["Mobile Applications"])


class PaginatedMobileAppsResponse(BaseModel):
    items: list[MobileAppResponse]
    total: int
    page: int
    page_size: int


@router.post(
    "",
    response_model=MobileAppResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a mobile application target",
)
def create_mobile_app(
    payload: MobileAppCreate,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> MobileAppResponse:
    return service.create_mobile_app(user_id=current_user.id, payload=payload)


@router.get("", response_model=PaginatedMobileAppsResponse, summary="List owned mobile apps")
def list_mobile_apps(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> PaginatedMobileAppsResponse:
    items, total = service.list_mobile_apps(
        user_id=current_user.id, page=page, page_size=page_size
    )
    return PaginatedMobileAppsResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{app_id}", response_model=MobileAppResponse, summary="Get an owned mobile app")
def get_mobile_app(
    app_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> MobileAppResponse:
    return service.get_mobile_app(user_id=current_user.id, app_id=app_id)


@router.delete(
    "/{app_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an owned mobile app target",
)
def delete_mobile_app(
    app_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> None:
    service.delete_mobile_app(user_id=current_user.id, app_id=app_id)
