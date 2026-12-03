"""FastAPI dependency injection providers for authentication and services."""

import uuid
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import TokenError, TokenPayload, decode_token
from app.database.models.user import User
from app.database.session import get_db
from app.repositories.consent_repository import ConsentRepository
from app.repositories.evidence_repository import EvidenceRepository
from app.repositories.target_repository import TargetRepository
from app.repositories.user_repository import UserRepository
from app.repositories.extension_snapshot_repository import ExtensionSnapshotRepository
from app.services.auth_service import AuthService
from app.services.consent_service import ConsentService
from app.services.dashboard_service import DashboardService
from app.services.evidence_service import EvidenceService
from app.services.extension_snapshot_service import ExtensionSnapshotService
from app.repositories.artifact_repository import ArtifactRepository
from app.services.target_service import TargetService
from app.repositories.apk_analysis_repository import SqlApkAnalysisRepository
from app.services.apk_analysis_service import ApkAnalysisService
from app.services.website_scan_service import WebsiteScanService

bearer_scheme = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Resolved authenticated user alongside validated JWT claims."""

    user: User
    claims: TokenPayload


def get_auth_service(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(UserRepository(db), settings)


def get_consent_service(db: Session = Depends(get_db)) -> ConsentService:
    return ConsentService(ConsentRepository(db))


def get_target_service(db: Session = Depends(get_db)) -> TargetService:
    return TargetService(TargetRepository(db))


def get_evidence_service(db: Session = Depends(get_db)) -> EvidenceService:
    return EvidenceService(EvidenceRepository(db), TargetRepository(db))


def get_apk_analysis_service(db: Session = Depends(get_db)) -> ApkAnalysisService:
    return ApkAnalysisService(SqlApkAnalysisRepository(db))


def get_website_scan_service(db: Session = Depends(get_db)) -> WebsiteScanService:
    return WebsiteScanService(
        targets=TargetRepository(db),
        artifacts=ArtifactRepository(db),
    )


def get_dashboard_service(db: Session = Depends(get_db)) -> DashboardService:
    return DashboardService(TargetRepository(db), EvidenceRepository(db))


def get_extension_snapshot_service(db: Session = Depends(get_db)) -> ExtensionSnapshotService:
    return ExtensionSnapshotService(
        consents=ConsentService(ConsentRepository(db)),
        targets=TargetRepository(db),
        snapshots=ExtensionSnapshotRepository(db),
    )


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthenticatedPrincipal:
    """Validate Bearer JWT, check revocation list, and return the active user."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials were not provided.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        claims = decode_token(credentials.credentials, settings, expected_type="access")
    except TokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    repo = UserRepository(db)
    if repo.is_token_revoked(claims.jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session token has been revoked.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        user_uuid = uuid.UUID(claims.sub)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed user subject in token.",
        ) from exc

    user = repo.get_by_id(user_uuid)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
        )

    return AuthenticatedPrincipal(user=user, claims=claims)


def get_current_user(
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> User:
    return principal.user
