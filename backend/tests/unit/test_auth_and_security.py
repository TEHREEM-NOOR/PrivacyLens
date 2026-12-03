"""Unit tests for Argon2id password hashing, JWT tokens, and logging redaction."""

import uuid

import pytest

from app.core.config import Settings
from app.core.logging import redact_mapping
from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    verify_password,
)


def test_argon2id_password_hashing_and_verification():
    hashed = hash_password("PrivacyLens2026!")
    assert hashed.startswith("$argon2id$")
    assert verify_password("PrivacyLens2026!", hashed) is True
    assert verify_password("WrongPassword1", hashed) is False


def test_jwt_access_and_refresh_type_separation(test_settings: Settings):
    uid = uuid.uuid4()
    access = create_access_token(uid, "user", test_settings)
    refresh = create_refresh_token(uid, test_settings)

    access_claims = decode_token(access.token, test_settings, expected_type="access")
    assert access_claims.sub == str(uid)
    assert access_claims.jti == access.jti

    with pytest.raises(TokenError):
        decode_token(refresh.token, test_settings, expected_type="access")
    with pytest.raises(TokenError):
        decode_token(access.token, test_settings, expected_type="refresh")


def test_log_redaction_strips_secrets():
    cleaned = redact_mapping(
        {
            "email": "user@example.com",
            "password": "Secret123",
            "nested": {"access_token": "jwt-123", "status": "ok"},
        }
    )
    assert cleaned["email"] == "user@example.com"
    assert cleaned["password"] == "[REDACTED]"
    assert cleaned["nested"]["access_token"] == "[REDACTED]"
    assert cleaned["nested"]["status"] == "ok"
