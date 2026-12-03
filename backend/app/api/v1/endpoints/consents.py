"""User consent management endpoints."""

from fastapi import APIRouter, Depends

from app.core.dependencies import get_consent_service, get_current_user
from app.database.models.user import User
from app.schemas.consent import (
    ConsentCategory,
    ConsentHistoryResponse,
    ConsentResponse,
    ConsentUpdateRequest,
)
from app.services.consent_service import ConsentService

router = APIRouter(prefix="/auth/consents", tags=["Consents"])


@router.get("", response_model=list[ConsentResponse], summary="List user consent preferences")
def list_consents(
    current_user: User = Depends(get_current_user),
    service: ConsentService = Depends(get_consent_service),
) -> list[ConsentResponse]:
    return service.list_consents(current_user.id)


@router.get(
    "/history",
    response_model=list[ConsentHistoryResponse],
    summary="List immutable user consent decision history",
)
def get_consent_history(
    current_user: User = Depends(get_current_user),
    service: ConsentService = Depends(get_consent_service),
) -> list[ConsentHistoryResponse]:
    return service.get_history(current_user.id)


@router.put(
    "/{category}",
    response_model=ConsentResponse,
    summary="Grant or revoke a specific user consent category",
)
def update_consent(
    category: ConsentCategory,
    payload: ConsentUpdateRequest,
    current_user: User = Depends(get_current_user),
    service: ConsentService = Depends(get_consent_service),
) -> ConsentResponse:
    return service.update_consent(
        user_id=current_user.id,
        category=category,
        payload=payload,
    )
