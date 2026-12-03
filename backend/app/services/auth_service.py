"""Authentication and user account lifecycle service."""

import uuid

from app.core.config import Settings
from app.core.security import (
    TokenError,
    TokenPayload,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.database.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.auth import (
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
    UserUpdateRequest,
)
from app.services.exceptions import AuthenticationError, ConflictError


class AuthService:
    """Handles registration, Argon2id verification, JWT issuance, and revocation."""

    def __init__(self, users: UserRepository, settings: Settings) -> None:
        self.users = users
        self.settings = settings

    def register(self, payload: UserRegisterRequest) -> TokenResponse:
        existing = self.users.get_by_email(payload.email)
        if existing is not None:
            raise ConflictError("An account with this email address already exists.")

        hashed = hash_password(payload.password)
        user = self.users.create(
            email=payload.email,
            hashed_password=hashed,
            full_name=payload.full_name,
        )
        return self._issue_tokens(user)

    def login(self, payload: UserLoginRequest) -> TokenResponse:
        user = self.users.get_by_email(payload.email)
        if user is None or not verify_password(payload.password, user.hashed_password):
            raise AuthenticationError("Invalid email or password.")
        if not user.is_active:
            raise AuthenticationError("User account is disabled.")
        return self._issue_tokens(user)

    def refresh(self, refresh_token: str) -> TokenResponse:
        try:
            claims = decode_token(refresh_token, self.settings, expected_type="refresh")
        except TokenError as exc:
            raise AuthenticationError(str(exc)) from exc

        if self.users.is_token_revoked(claims.jti):
            raise AuthenticationError("Refresh token has been revoked.")

        user = self.users.get_by_id(uuid.UUID(claims.sub))
        if user is None or not user.is_active:
            raise AuthenticationError("User account not found or inactive.")

        # Rotate refresh token: revoke the used refresh token before issuing a new pair
        self.users.revoke_token(
            jti=claims.jti,
            user_id=user.id,
            token_type="refresh",
            expires_at=claims.exp,
        )
        return self._issue_tokens(user)

    def logout(
        self,
        *,
        access_claims: TokenPayload,
        user: User,
        refresh_token: str | None = None,
    ) -> None:
        self.users.revoke_token(
            jti=access_claims.jti,
            user_id=user.id,
            token_type="access",
            expires_at=access_claims.exp,
        )
        if refresh_token:
            try:
                refresh_claims = decode_token(
                    refresh_token, self.settings, expected_type="refresh"
                )
                if refresh_claims.sub == str(user.id):
                    self.users.revoke_token(
                        jti=refresh_claims.jti,
                        user_id=user.id,
                        token_type="refresh",
                        expires_at=refresh_claims.exp,
                    )
            except TokenError:
                # Ignore malformed/already-expired optional refresh token on logout
                pass

    def update_profile(self, user: User, payload: UserUpdateRequest) -> User:
        return self.users.update(
            user,
            full_name=payload.full_name,
            retention_days=payload.retention_days,
        )

    def delete_account(self, user: User) -> None:
        self.users.delete(user)

    def _issue_tokens(self, user: User) -> TokenResponse:
        access = create_access_token(user.id, user.role, self.settings)
        refresh = create_refresh_token(user.id, self.settings)
        return TokenResponse(
            access_token=access.token,
            refresh_token=refresh.token,
            token_type="bearer",
            expires_in_seconds=self.settings.access_token_expire_minutes * 60,
            user=UserResponse.model_validate(user),
        )
