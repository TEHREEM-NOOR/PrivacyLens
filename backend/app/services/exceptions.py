"""Domain exceptions translated into safe HTTP responses by centralized handlers."""


class DomainError(Exception):
    """Base domain exception with HTTP status mapping."""

    status_code: int = 400
    error_code: str = "domain_error"

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ConflictError(DomainError):
    status_code = 409
    error_code = "conflict"


class AuthenticationError(DomainError):
    status_code = 401
    error_code = "unauthorized"


class ForbiddenError(DomainError):
    status_code = 403
    error_code = "forbidden"


class NotFoundError(DomainError):
    status_code = 404
    error_code = "not_found"


class ValidationDomainError(DomainError):
    status_code = 422
    error_code = "validation_error"


class PayloadTooLargeError(DomainError):
    status_code = 413
    error_code = "payload_too_large"
