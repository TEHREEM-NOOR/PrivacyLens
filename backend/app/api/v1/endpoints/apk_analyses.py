"""Authenticated APK analysis upload and owner-isolated history."""

import uuid
from typing import BinaryIO

from fastapi import APIRouter, Depends, File, Query, UploadFile, status

from app.core.dependencies import get_apk_analysis_service, get_current_user
from app.database.models.user import User
from app.schemas.apk_analysis import (
    AnalysisEvidenceResponse,
    ApkAnalysisCreated,
    ApkAnalysisDetail,
    PaginatedApkAnalyses,
    PermissionFindingsResponse,
    SdkFindingsResponse,
)
from app.services.apk_analysis_service import ApkAnalysisService

router = APIRouter(prefix="/mobile/apk-analyses", tags=["APK analyses"])


@router.post(
    "",
    response_model=ApkAnalysisCreated,
    status_code=status.HTTP_201_CREATED,
    summary="Analyze an uploaded APK for the authenticated user",
)
def create_apk_analysis(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> ApkAnalysisCreated:
    source: BinaryIO = file.file
    return service.analyze_upload(user_id=current_user.id, source=source)


@router.get("", response_model=PaginatedApkAnalyses, summary="List the authenticated user's APK analyses")
def list_apk_analyses(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> PaginatedApkAnalyses:
    return service.list_analyses(user_id=current_user.id, page=page, page_size=page_size)


@router.get(
    "/{analysis_id}",
    response_model=ApkAnalysisDetail,
    summary="Get one owned APK analysis",
)
def get_apk_analysis(
    analysis_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> ApkAnalysisDetail:
    return service.get_analysis(user_id=current_user.id, analysis_id=analysis_id)


@router.get(
    "/{analysis_id}/permissions",
    response_model=PermissionFindingsResponse,
    summary="List permission findings for one owned APK analysis",
)
def list_apk_permissions(
    analysis_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> PermissionFindingsResponse:
    return service.list_permissions(user_id=current_user.id, analysis_id=analysis_id)


@router.get(
    "/{analysis_id}/sdks",
    response_model=SdkFindingsResponse,
    summary="List SDK catalog matches for one owned APK analysis",
)
def list_apk_sdks(
    analysis_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> SdkFindingsResponse:
    return service.list_sdks(user_id=current_user.id, analysis_id=analysis_id)


@router.get(
    "/{analysis_id}/evidence",
    response_model=AnalysisEvidenceResponse,
    summary="List evidence stored for one owned APK analysis",
)
def list_apk_evidence(
    analysis_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    service: ApkAnalysisService = Depends(get_apk_analysis_service),
) -> AnalysisEvidenceResponse:
    return service.list_evidence(user_id=current_user.id, analysis_id=analysis_id)
