"""Safe domain exceptions for the controlled website scanner."""


class ScannerError(Exception):
    """Base error for scanner failures with sanitized user-safe messaging."""

    error_code: str = "scanner_error"

    def __init__(self, message: str, *, error_code: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code


class InvalidTargetURLError(ScannerError):
    """Raised when a target URL is malformed or uses an unsupported scheme/port."""

    error_code = "invalid_target_url"


class BlockedTargetError(ScannerError):
    """Raised when SSRF protection blocks a target, redirect, or DNS rebinding attempt."""

    error_code = "blocked_target"


class ScanTimeoutError(ScannerError):
    """Raised when browser navigation or scan execution exceeds configured timeout."""

    error_code = "scan_timeout"


class ResourceLimitExceededError(ScannerError):
    """Raised when redirect, request count, byte size, or concurrency limits are exceeded."""

    error_code = "resource_limit_exceeded"
