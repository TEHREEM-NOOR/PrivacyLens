"""Application configuration loaded from environment variables."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    """Typed environment settings for PRIVACYLENS backend."""

    model_config = SettingsConfigDict(
        env_file=(PROJECT_ROOT / ".env", Path("backend/.env"), Path(".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = Field(default="PRIVACYLENS")
    app_version: str = Field(default="0.1.0")
    environment: Literal["development", "test", "staging", "production"] = Field(
        default="development"
    )
    log_level: str = Field(default="INFO")
    api_v1_prefix: str = Field(default="/api/v1")

    database_url: str = Field(
        default="postgresql+psycopg://privacylens:change_me_strong_local_password@127.0.0.1:5432/privacylens"
    )

    jwt_secret_key: str = Field(min_length=32)
    jwt_algorithm: str = Field(default="HS256")
    access_token_expire_minutes: int = Field(default=30, ge=5, le=1440)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=90)

    cors_origins: str = Field(default="http://localhost:5173,http://127.0.0.1:5173")

    # Website Scanner Foundation (M2-T01)
    scanner_headless: bool = Field(default=True)
    scanner_navigation_timeout_ms: int = Field(default=15000, ge=1000, le=60000)
    scanner_max_redirects: int = Field(default=5, ge=0, le=15)
    scanner_max_requests: int = Field(default=150, ge=10, le=2000)
    scanner_max_response_bytes: int = Field(default=10_485_760, ge=102_400, le=104_857_600)
    scanner_max_total_bytes: int = Field(default=26_214_400, ge=262_144, le=262_144_000)
    scanner_max_concurrency: int = Field(default=2, ge=1, le=16)

    @field_validator("database_url")
    @classmethod
    def validate_postgres_url(cls, value: str) -> str:
        if not value.startswith("postgresql"):
            raise ValueError(
                "DATABASE_URL must be a PostgreSQL connection string (e.g., postgresql+psycopg://...)."
            )
        return value

    @field_validator("jwt_secret_key")
    @classmethod
    def reject_placeholder_secret(cls, value: str, info) -> str:
        env = info.data.get("environment", "development")
        if env in ("staging", "production") and "replace_with" in value.lower():
            raise ValueError("JWT_SECRET_KEY must not use a placeholder value in staging/production.")
        return value

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
