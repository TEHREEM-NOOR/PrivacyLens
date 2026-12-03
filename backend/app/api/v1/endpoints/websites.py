"""User-owned website target registry endpoints."""

import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel

from app.core.dependencies import get_current_user, get_target_service
from app.database.models.user import User
from app.schemas.targets import WebsiteCreate, WebsiteResponse
from app.services.target_service import TargetService

router = APIRouter(prefix="/websites", tags=["Websites"])


class PaginatedWebsitesResponse(BaseModel):
    items: list[WebsiteResponse]
    total: int
    page: int
    page_size: int


@router.post(
    "",
    response_model=WebsiteResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a website target for the authenticated user",
)
def create_website(
    payload: WebsiteCreate,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> WebsiteResponse:
    return service.create_website(user_id=current_user.id, payload=payload)


@router.get("", response_model=PaginatedWebsitesResponse, summary="List owned websites")
def list_websites(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> PaginatedWebsitesResponse:
    items, total = service.list_websites(user_id=current_user.id, page=page, page_size=page_size)
    return PaginatedWebsitesResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{website_id}", response_model=WebsiteResponse, summary="Get an owned website")
def get_website(
    website_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> WebsiteResponse:
    return service.get_website(user_id=current_user.id, website_id=website_id)


@router.delete(
    "/{website_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete an owned website target",
)
def delete_website(
    website_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> None:
    service.delete_website(user_id=current_user.id, website_id=website_id)
