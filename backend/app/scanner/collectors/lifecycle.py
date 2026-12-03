"""Lifecycle adapter that runs the M2-T02 collectors inside M2-T01 hooks.

One collector failure is recorded and the remaining collectors still run.
Collected secrets are not copied into the failure record.
"""

import inspect
import logging
import re
from typing import Any

from app.scanner.collectors.cookies import CookieCollector
from app.scanner.collectors.limits import CollectionLimits
from app.scanner.collectors.network import NetworkCollector
from app.scanner.collectors.resources import ResourceCollector
from app.scanner.collectors.storage import StorageCollector
from app.scanner.context import ScanContext
from app.scanner.hooks import NoOpScanHooks
from app.scanner.observations import (
    COLLECTION_LIMITATIONS,
    CollectorFailureRecord,
    WebsiteCollectionResult,
)
from app.scanner.redaction import redact_url

logger = logging.getLogger("privacylens.scanner.collection")

_SAFE_MESSAGES = {
    "cookies": "Cookie collection failed. Cookie values were not recorded.",
    "storage": "Storage collection failed. Storage values were not recorded.",
    "network": "Network observation failed. Request bodies and headers were not recorded.",
    "resources": "External resource collection failed.",
    "lifecycle": "A collection hook failed unexpectedly. Collected values were not recorded.",
}

_OPERATIONS = frozenset(
    {
        "observe_request",
        "observe_response",
        "mark_failed",
        "collect",
        "register_listener",
        "on_before_navigate",
        "on_request",
        "on_response",
        "on_after_navigate",
        "on_error",
        "on_cleanup",
        "hook",
    }
)

_ERROR_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,80}$")
_MAX_ERRORS = 20


class WebsiteDataCollectionHooks(NoOpScanHooks):
    """Scan hooks that collect cookies, storage, network calls, and external resources."""

    def __init__(
        self,
        *,
        limits: CollectionLimits | None = None,
        cookie_collector: CookieCollector | None = None,
        storage_collector: StorageCollector | None = None,
        network_collector: NetworkCollector | None = None,
        resource_collector: ResourceCollector | None = None,
    ) -> None:
        resolved = limits or CollectionLimits()
        self.limits = resolved
        self.cookie_collector = cookie_collector or CookieCollector(max_items=resolved.max_cookies)
        self.storage_collector = storage_collector or StorageCollector(
            max_items=resolved.max_storage_entries,
            max_frames=resolved.max_storage_frames,
        )
        self.network_collector = network_collector or NetworkCollector(
            max_items=resolved.max_network_observations
        )
        self.resource_collector = resource_collector or ResourceCollector(
            max_items=resolved.max_external_resources
        )
        self.collector_errors: list[CollectorFailureRecord] = []
        self._context: ScanContext | None = None
        self._caps_applied = False

    def prepare_scan(self) -> None:
        """Drop observations from an earlier scan on this hook instance."""
        self.cookie_collector.reset()
        self.storage_collector.reset()
        self.network_collector.reset()
        self.resource_collector.reset()
        self.collector_errors.clear()
        self._context = None
        self._caps_applied = False

    def _remember(self, context: ScanContext) -> None:
        self._context = context
        if self._caps_applied:
            return
        self.network_collector.apply_cap(context.config.max_requests)
        self.resource_collector.apply_cap(context.config.max_requests)
        self._caps_applied = True

    def _record(self, collector: str, operation: str, exc: BaseException) -> None:
        if len(self.collector_errors) >= _MAX_ERRORS:
            return
        error_type = type(exc).__name__
        if _ERROR_TYPE_RE.fullmatch(error_type) is None:
            error_type = "Exception"
        safe_operation = operation if operation in _OPERATIONS else "hook"
        safe_collector = collector if collector in _SAFE_MESSAGES else "lifecycle"
        self.collector_errors.append(
            CollectorFailureRecord(
                collector=safe_collector,  # type: ignore[arg-type]
                operation=safe_operation,
                error_type=error_type,
                message=_SAFE_MESSAGES[safe_collector],
            )
        )
        logger.debug(
            "Collector operation failed",
            extra={
                "extra_data": {
                    "collector": safe_collector,
                    "operation": safe_operation,
                    "error_type": error_type,
                }
            },
        )

    async def _run(self, collector: str, operation: str, fn: Any, *args: Any, **kwargs: Any) -> None:
        try:
            outcome = fn(*args, **kwargs)
            if inspect.isawaitable(outcome):
                await outcome
        except Exception as exc:
            self._record(collector, operation, exc)

    def record_unexpected(self, hook_name: str, exc: BaseException) -> None:
        self._record("lifecycle", hook_name, exc)

    async def on_before_navigate(self, context: ScanContext, page: Any) -> None:
        self.prepare_scan()
        self._remember(context)
        self._register_failure_listener(page)

    def _register_failure_listener(self, page: Any) -> None:
        try:
            register = getattr(page, "on", None)
        except Exception as exc:
            self._record("network", "register_listener", exc)
            return
        if not callable(register):
            return

        def _on_request_failed(request: Any) -> None:
            try:
                self.network_collector.mark_failed(request)
            except Exception as exc:
                self._record("network", "mark_failed", exc)

        try:
            register("requestfailed", _on_request_failed)
        except Exception as exc:
            self._record("network", "register_listener", exc)

    async def on_request(self, context: ScanContext, request: Any) -> None:
        self._remember(context)
        scan_id = str(context.scan_id)
        hostname = context.target.hostname
        await self._run(
            "network",
            "observe_request",
            self.network_collector.observe_request,
            request,
            target_hostname=hostname,
            scan_id=scan_id,
        )
        await self._run(
            "resources",
            "observe_request",
            self.resource_collector.observe_request,
            request,
            target_hostname=hostname,
            scan_id=scan_id,
        )

    async def on_response(self, context: ScanContext, response: Any) -> None:
        self._remember(context)
        await self._run(
            "network",
            "observe_response",
            self.network_collector.observe_response,
            response,
            target_hostname=context.target.hostname,
            scan_id=str(context.scan_id),
        )

    async def on_after_navigate(self, context: ScanContext, page: Any) -> None:
        self._remember(context)
        scan_id = str(context.scan_id)
        hostname = context.target.hostname
        target_url = redact_url(context.target.normalized_url)
        await self._run(
            "cookies",
            "collect",
            self.cookie_collector.collect_from_page,
            page,
            target_hostname=hostname,
            scan_id=scan_id,
        )
        await self._run(
            "storage",
            "collect",
            self.storage_collector.collect_from_page,
            page,
            target_hostname=hostname,
            scan_id=scan_id,
            target_url=target_url,
        )

    def export_observations(self) -> WebsiteCollectionResult:
        """Return the observations gathered so far, including partial results."""
        context = self._context
        scan_id = str(context.scan_id) if context is not None else None
        target_url = redact_url(context.target.normalized_url) if context is not None else None
        hostname = context.target.hostname if context is not None else None
        return WebsiteCollectionResult(
            scan_id=scan_id,
            target_url=target_url,
            target_hostname=hostname,
            cookies=list(self.cookie_collector.observations),
            storage=list(self.storage_collector.observations),
            network=list(self.network_collector.observations),
            external_resources=list(self.resource_collector.observations),
            collector_errors=list(self.collector_errors),
            truncated={
                "cookies": self.cookie_collector.truncated,
                "storage": self.storage_collector.truncated,
                "network": self.network_collector.truncated,
                "external_resources": self.resource_collector.truncated,
            },
            limitations=list(COLLECTION_LIMITATIONS),
        )


class CompositeScanHooks:
    """Run collection hooks, then caller hooks. Collection faults stay inside collection."""

    def __init__(self, primary: WebsiteDataCollectionHooks, secondary: Any) -> None:
        self.primary = primary
        self.secondary = secondary

    async def _invoke(self, name: str, *args: Any) -> None:
        primary_method = getattr(self.primary, name)
        try:
            outcome = primary_method(*args)
            if inspect.isawaitable(outcome):
                await outcome
        except Exception as exc:
            self.primary.record_unexpected(name, exc)
        secondary_method = getattr(self.secondary, name)
        outcome = secondary_method(*args)
        if inspect.isawaitable(outcome):
            await outcome

    async def on_before_navigate(self, context: ScanContext, page: Any) -> None:
        await self._invoke("on_before_navigate", context, page)

    async def on_request(self, context: ScanContext, request: Any) -> None:
        await self._invoke("on_request", context, request)

    async def on_response(self, context: ScanContext, response: Any) -> None:
        await self._invoke("on_response", context, response)

    async def on_after_navigate(self, context: ScanContext, page: Any) -> None:
        await self._invoke("on_after_navigate", context, page)

    async def on_error(self, context: ScanContext, error: Exception) -> None:
        await self._invoke("on_error", context, error)

    async def on_cleanup(self, context: ScanContext) -> None:
        await self._invoke("on_cleanup", context)

    def export_observations(self) -> WebsiteCollectionResult:
        return self.primary.export_observations()
