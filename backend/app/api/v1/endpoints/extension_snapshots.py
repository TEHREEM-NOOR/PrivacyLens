"""Consent-gated browser snapshot ingest.

The handler reads a size-capped body and never passes a client consent flag
or user id into the service. Rejected submissions are HTTP errors and do not
store a snapshot.
"""

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response, status
from pydantic import ValidationError

from app.core.dependencies import get_current_user, get_extension_snapshot_service
from app.database.models.user import User
from app.schemas.extension_snapshot import (
    MAX_SNAPSHOT_BODY_BYTES,
    SnapshotAcceptedResponse,
    SnapshotCreate,
    SnapshotDetailResponse,
    SnapshotListResponse,
)
from app.services.exceptions import ValidationDomainError
from app.services.extension_snapshot_service import ExtensionSnapshotService

router = APIRouter(prefix="/extension/snapshots", tags=["Extension snapshots"])


@router.post(
    "",
    response_model=SnapshotAcceptedResponse,
    summary="Store browser-observed metadata for the authenticated user",
)
async def submit_snapshot(
    request: Request,
    response: Response,
    current_user: User = Depends(get_current_user),
    service: ExtensionSnapshotService = Depends(get_extension_snapshot_service),
) -> SnapshotAcceptedResponse:
    payload = _parse_snapshot_body(await _limited_body(request))
    result, created = service.submit(user_id=current_user.id, payload=payload)
    response.status_code = status.HTTP_201_CREATED if created else status.HTTP_200_OK
    return result


@router.get(
    "",
    response_model=SnapshotListResponse,
    summary="List extension snapshots owned by the authenticated user",
)
def list_snapshots(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    service: ExtensionSnapshotService = Depends(get_extension_snapshot_service),
) -> SnapshotListResponse:
    return service.list_for_user(user_id=current_user.id, page=page, page_size=page_size)


@router.get(
    "/{snapshot_id}",
    response_model=SnapshotDetailResponse,
    summary="Read one extension snapshot owned by the authenticated user",
)
def get_snapshot(
    snapshot_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: ExtensionSnapshotService = Depends(get_extension_snapshot_service),
) -> SnapshotDetailResponse:
    return service.get_for_user(user_id=current_user.id, snapshot_id=snapshot_id)


async def _limited_body(request: Request) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_length = int(declared)
        except ValueError:
            raise ValidationDomainError("Content-Length is not valid.") from None
        if declared_length > MAX_SNAPSHOT_BODY_BYTES:
            raise ValidationDomainError("The snapshot body is too large.")
    raw = await request.body()
    if len(raw) > MAX_SNAPSHOT_BODY_BYTES:
        raise ValidationDomainError("The snapshot body is too large.")
    return raw


def _parse_snapshot_body(raw: bytes) -> SnapshotCreate:
    try:
        return SnapshotCreate.model_validate_json(raw)
    except ValidationError as exc:
        fields: list[str] = []
        for err in exc.errors():
            location = err.get("loc") or ()
            name = ".".join(str(part) for part in location if part != "body")
            if name and name not in fields:
                fields.append(name)
        detail = ", ".join(fields) if fields else "body"
        raise ValidationDomainError(f"The snapshot request is invalid ({detail}).") from exc
