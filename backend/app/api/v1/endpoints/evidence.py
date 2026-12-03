"""Unified Evidence API endpoints with strict user ownership and filtering."""

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query, status

from app.core.dependencies import get_current_user, get_evidence_service
from app.database.models.user import User
from app.evidence.schemas import (
    EvidenceCreate,
    EvidenceResponse,
    EvidenceSummaryResponse,
    EvidenceType,
    PaginatedEvidenceResponse,
    Platform,
    TargetType,
)
from app.services.evidence_service import EvidenceService

router = APIRouter(prefix="/evidence", tags=["Evidence"])


@router.post(
    "",
    response_model=EvidenceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a standardized privacy evidence record",
)
def create_evidence(
    payload: EvidenceCreate,
    current_user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> EvidenceResponse:
    return service.create_evidence(user_id=current_user.id, payload=payload)


@router.get(
    "/summary",
    response_model=EvidenceSummaryResponse,
    summary="Summarize user evidence separated by type, platform, and category",
)
def get_evidence_summary(
    current_user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> EvidenceSummaryResponse:
    return service.get_summary(user_id=current_user.id)


@router.get(
    "",
    response_model=PaginatedEvidenceResponse,
    summary="List and filter owned privacy evidence records",
)
def list_evidence(
    target_type: TargetType | None = None,
    target_id: uuid.UUID | None = None,
    platform: Platform | None = None,
    evidence_type: EvidenceType | None = None,
    evidence_category: str | None = Query(default=None, min_length=1, max_length=64),
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> PaginatedEvidenceResponse:
    return service.list_evidence(
        user_id=current_user.id,
        target_type=target_type,
        target_id=target_id,
        platform=platform,
        evidence_type=evidence_type,
        evidence_category=evidence_category,
        date_from=date_from,
        date_to=date_to,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{evidence_id}",
    response_model=EvidenceResponse,
    summary="Retrieve a single owned evidence record",
)
def get_evidence(
    evidence_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: EvidenceService = Depends(get_evidence_service),
) -> EvidenceResponse:
    return service.get_evidence(user_id=current_user.id, evidence_id=evidence_id)
