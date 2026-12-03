"""Authentication endpoints: register, login, refresh, logout, and current user."""

from fastapi import APIRouter, Depends, status

from app.core.dependencies import (
    AuthenticatedPrincipal,
    get_auth_service,
    get_current_principal,
    get_current_user,
)
from app.database.models.user import User
from app.schemas.auth import (
    LogoutRequest,
    RefreshTokenRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    payload: UserRegisterRequest,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    return service.register(payload)


@router.post("/login", response_model=TokenResponse, summary="Authenticate and issue JWT pair")
def login(
    payload: UserLoginRequest,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    return service.login(payload)


@router.post("/refresh", response_model=TokenResponse, summary="Rotate refresh token for new tokens")
def refresh(
    payload: RefreshTokenRequest,
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    return service.refresh(payload.refresh_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Revoke active JWT session")
def logout(
    payload: LogoutRequest | None = None,
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> None:
    service.logout(
        access_claims=principal.claims,
        user=principal.user,
        refresh_token=payload.refresh_token if payload else None,
    )


@router.get("/me", response_model=UserResponse, summary="Get authenticated user profile")
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)
