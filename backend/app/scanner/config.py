"""Immutable scanner execution configuration with safe resource defaults."""

from pydantic import BaseModel, ConfigDict, Field

from app.core.config import Settings, get_settings


class ScanConfig(BaseModel):
    """Controls Playwright browser execution, timeouts, and resource limits."""

    model_config = ConfigDict(frozen=True)

    headless: bool = Field(default=True)
    navigation_timeout_ms: int = Field(default=15000, ge=1000, le=60000)
    wait_after_load_ms: int = Field(default=1500, ge=0, le=15000)
    max_redirects: int = Field(default=5, ge=0, le=15)
    max_requests: int = Field(default=150, ge=1, le=2000)
    max_response_bytes: int = Field(default=10_485_760, ge=1024, le=104_857_600)
    max_total_bytes: int = Field(default=26_214_400, ge=1024, le=262_144_000)
    max_concurrency: int = Field(default=2, ge=1, le=16)
    allowed_ports: tuple[int, ...] = Field(default=(80, 443))
    viewport_width: int = Field(default=1366, ge=320, le=3840)
    viewport_height: int = Field(default=768, ge=240, le=2160)
    user_agent: str = Field(
        default="PrivacyLensScanner/0.1 (+https://privacylens.local/docs/scanner)"
    )

    @classmethod
    def from_settings(cls, settings: Settings | None = None) -> "ScanConfig":
        """Build a ScanConfig from application environment settings."""
        cfg = settings or get_settings()
        return cls(
            headless=cfg.scanner_headless,
            navigation_timeout_ms=cfg.scanner_navigation_timeout_ms,
            max_redirects=cfg.scanner_max_redirects,
            max_requests=cfg.scanner_max_requests,
            max_response_bytes=cfg.scanner_max_response_bytes,
            max_total_bytes=cfg.scanner_max_total_bytes,
            max_concurrency=cfg.scanner_max_concurrency,
        )
