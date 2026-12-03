"""Authenticated website scan execution and owned result retrieval."""

import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel

from app.core.dependencies import get_current_user, get_target_service, get_website_scan_service
from app.database.models.user import User
from app.evidence.schemas import EvidenceResponse
from app.schemas.scans import (
    CookieObservationResponse,
    NetworkObservationResponse,
    StorageObservationResponse,
    TrackerAssessmentResponse,
    WebsiteScanCreate,
)
from app.schemas.targets import ScanResponse
from app.services.target_service import TargetService
from app.services.website_scan_service import WebsiteScanService, to_paginated

router = APIRouter(prefix="/scans", tags=["Scans"])


class PaginatedScansResponse(BaseModel):
    items: list[ScanResponse]
    total: int
    page: int
    page_size: int


class PaginatedCookiesResponse(BaseModel):
    items: list[CookieObservationResponse]
    total: int
    page: int
    page_size: int


class PaginatedStorageResponse(BaseModel):
    items: list[StorageObservationResponse]
    total: int
    page: int
    page_size: int


class PaginatedNetworkResponse(BaseModel):
    items: list[NetworkObservationResponse]
    total: int
    page: int
    page_size: int


class PaginatedAssessmentsResponse(BaseModel):
    items: list[TrackerAssessmentResponse]
    total: int
    page: int
    page_size: int


class PaginatedEvidenceResponse(BaseModel):
    items: list[EvidenceResponse]
    total: int
    page: int
    page_size: int


@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Start a website privacy scan for the authenticated user",
)
async def start_website_scan(
    payload: WebsiteScanCreate,
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> ScanResponse:
    return await service.start_scan(user_id=current_user.id, raw_url=payload.url)


@router.get("", response_model=PaginatedScansResponse, summary="List owned scan records")
def list_scans(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> PaginatedScansResponse:
    items, total = service.list_scans(user_id=current_user.id, page=page, page_size=page_size)
    return PaginatedScansResponse(items=items, total=total, page=page, page_size=page_size)


@router.get("/{scan_id}", response_model=ScanResponse, summary="Get an owned scan record")
def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: TargetService = Depends(get_target_service),
) -> ScanResponse:
    return service.get_scan(user_id=current_user.id, scan_id=scan_id)


@router.get(
    "/{scan_id}/cookies",
    response_model=PaginatedCookiesResponse,
    summary="List cookie metadata stored for an owned scan",
)
def list_scan_cookies(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_cookies(
        user_id=current_user.id, scan_id=scan_id, page=page, page_size=page_size
    )
    return to_paginated(items, total, page, page_size)


@router.get(
    "/{scan_id}/storage",
    response_model=PaginatedStorageResponse,
    summary="List storage key metadata stored for an owned scan",
)
def list_scan_storage(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_storage(
        user_id=current_user.id, scan_id=scan_id, page=page, page_size=page_size
    )
    return to_paginated(items, total, page, page_size)


@router.get(
    "/{scan_id}/network",
    response_model=PaginatedNetworkResponse,
    summary="List network metadata stored for an owned scan",
)
def list_scan_network(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_network(
        user_id=current_user.id, scan_id=scan_id, page=page, page_size=page_size
    )
    return to_paginated(items, total, page, page_size)


@router.get(
    "/{scan_id}/resources",
    response_model=PaginatedNetworkResponse,
    summary="List external script and resource metadata stored for an owned scan",
)
def list_scan_resources(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_network(
        user_id=current_user.id,
        scan_id=scan_id,
        page=page,
        page_size=page_size,
        resources_only=True,
    )
    return to_paginated(items, total, page, page_size)


@router.get(
    "/{scan_id}/assessments",
    response_model=PaginatedAssessmentsResponse,
    summary="List tracker assessments stored as evidence for an owned scan",
)
def list_scan_assessments(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_assessments(
        user_id=current_user.id, scan_id=scan_id, page=page, page_size=page_size
    )
    return to_paginated(items, total, page, page_size)


@router.get(
    "/{scan_id}/evidence",
    response_model=PaginatedEvidenceResponse,
    summary="List evidence records stored for an owned scan",
)
def list_scan_evidence(
    scan_id: uuid.UUID,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: WebsiteScanService = Depends(get_website_scan_service),
) -> dict:
    items, total = service.list_evidence(
        user_id=current_user.id, scan_id=scan_id, page=page, page_size=page_size
    )
    return to_paginated(items, total, page, page_size)
