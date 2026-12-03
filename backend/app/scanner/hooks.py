"""Lifecycle hook contract for extending the controlled website scanner in M2-T02+."""

from typing import Any, Protocol

from app.scanner.context import ScanContext


class ScanLifecycleHooks(Protocol):
    """Extension hooks invoked during controlled page inspection."""

    async def on_before_navigate(self, context: ScanContext, page: Any) -> None: ...

    async def on_request(self, context: ScanContext, request: Any) -> None: ...

    async def on_response(self, context: ScanContext, response: Any) -> None: ...

    async def on_after_navigate(self, context: ScanContext, page: Any) -> None: ...

    async def on_error(self, context: ScanContext, error: Exception) -> None: ...

    async def on_cleanup(self, context: ScanContext) -> None: ...


class NoOpScanHooks:
    """Default no-op lifecycle hooks used by the M2-T01 foundation scanner."""

    async def on_before_navigate(self, context: ScanContext, page: Any) -> None:
        return None

    async def on_request(self, context: ScanContext, request: Any) -> None:
        return None

    async def on_response(self, context: ScanContext, response: Any) -> None:
        return None

    async def on_after_navigate(self, context: ScanContext, page: Any) -> None:
        return None

    async def on_error(self, context: ScanContext, error: Exception) -> None:
        return None

    async def on_cleanup(self, context: ScanContext) -> None:
        return None
