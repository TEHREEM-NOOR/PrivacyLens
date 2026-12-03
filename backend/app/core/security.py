"""Password hashing (Argon2id) and JWT token management."""

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from jwt import InvalidTokenError

from app.core.config import Settings

_password_hasher = PasswordHasher()


class TokenError(Exception):
    """Raised when a JWT fails signature, expiry, or claim validation."""


@dataclass(frozen=True)
class IssuedToken:
    """Container for a newly minted JWT and its metadata."""

    token: str
    jti: str
    expires_at: datetime


@dataclass(frozen=True)
class TokenPayload:
    """Validated claims extracted from a JWT."""

    sub: str
    jti: str
    token_type: Literal["access", "refresh"]
    exp: datetime
    role: str | None = None


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against an Argon2id hash."""
    try:
        return _password_hasher.verify(hashed_password, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def create_access_token(
    user_id: uuid.UUID | str,
    role: str,
    settings: Settings,
) -> IssuedToken:
    """Issue a short-lived JWT access token with unique jti."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=settings.access_token_expire_minutes)
    jti = str(uuid.uuid4())
    payload = {
        "sub": str(user_id),
        "jti": jti,
        "type": "access",
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return IssuedToken(token=encoded, jti=jti, expires_at=expires_at)


def create_refresh_token(
    user_id: uuid.UUID | str,
    settings: Settings,
) -> IssuedToken:
    """Issue a JWT refresh token with unique jti."""
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=settings.refresh_token_expire_days)
    jti = str(uuid.uuid4())
    payload = {
        "sub": str(user_id),
        "jti": jti,
        "type": "refresh",
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return IssuedToken(token=encoded, jti=jti, expires_at=expires_at)


def decode_token(
    token: str,
    settings: Settings,
    expected_type: Literal["access", "refresh"],
) -> TokenPayload:
    """Decode and validate JWT signature, expiration, and token type."""
    try:
        raw = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "jti", "type", "exp", "iat"]},
        )
    except InvalidTokenError as exc:
        raise TokenError("Invalid or expired authentication token.") from exc

    token_type = raw.get("type")
    if token_type != expected_type:
        raise TokenError(f"Expected {expected_type} token.")

    return TokenPayload(
        sub=str(raw["sub"]),
        jti=str(raw["jti"]),
        token_type=token_type,
        exp=datetime.fromtimestamp(int(raw["exp"]), tz=timezone.utc),
        role=raw.get("role"),
    )
