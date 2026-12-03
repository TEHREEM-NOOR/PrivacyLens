"""Sanitized collector failures that are not scanner security errors."""


class CollectorExecutionError(Exception):
    """Raised for a collector fault.

    The message must be a fixed description. Do not interpolate cookie values,
    storage values, headers, or raw URLs into it.
    """

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.safe_message = message
