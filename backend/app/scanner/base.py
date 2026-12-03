"""Reusable controlled website scanner foundation with SSRF and resource guards."""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlparse, urlunparse

from app.core.logging import redact_mapping
from app.intelligence.trackers.engine import TrackerIntelligenceEngine
from app.intelligence.trackers.models import TrackerIntelligenceResult
from app.scanner.browser_manager import PlaywrightBrowserManager
from app.scanner.collectors.lifecycle import CompositeScanHooks, WebsiteDataCollectionHooks
from app.scanner.config import ScanConfig
from app.scanner.context import BlockedRequestRecord, ScanContext
from app.scanner.exceptions import (
    BlockedTargetError,
    ResourceLimitExceededError,
    ScannerError,
    ScanTimeoutError,
)
from app.scanner.hooks import NoOpScanHooks, ScanLifecycleHooks
from app.scanner.observations import WebsiteCollectionResult
from app.scanner.url_security import URLSecurityValidator

logger = logging.getLogger("privacylens.scanner.engine")


def _sanitize_url_for_log(raw_url: str) -> str:
    """Strip query strings and fragments from URLs before logging to avoid token leakage."""
    parsed = urlparse(raw_url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", ""))


@dataclass
class ScanExecutionResult:
    """Structured outcome of a controlled navigation session (no fabricated findings)."""

    scan_id: str
    status: str
    requested_url: str
    final_url: str | None = None
    http_status: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    blocked_requests: list[BlockedRequestRecord] = field(default_factory=list)
    request_count: int = 0
    total_bytes_received: int = 0
    duration_ms: float = 0.0
    error_code: str | None = None
    error_message: str | None = None
    collection: WebsiteCollectionResult | None = None
    tracker_intelligence: TrackerIntelligenceResult | None = None


class ControlledWebsiteScanner:
    """Base controlled website scanner enforcing SSRF protection, timeouts, and cleanup."""

    def __init__(
        self,
        *,
        browser_manager: PlaywrightBrowserManager | None = None,
        url_validator: URLSecurityValidator | None = None,
        config: ScanConfig | None = None,
        hooks: ScanLifecycleHooks | None = None,
        enable_collection: bool = True,
    ) -> None:
        self.config = config or ScanConfig()
        self.browser_manager = browser_manager or PlaywrightBrowserManager(self.config)
        self.url_validator = url_validator or URLSecurityValidator(
            allowed_ports=self.config.allowed_ports
        )
        self.collection_hooks: WebsiteDataCollectionHooks | None = None
        if isinstance(hooks, WebsiteDataCollectionHooks):
            self.collection_hooks = hooks
            self.hooks: ScanLifecycleHooks = hooks
        elif enable_collection:
            self.collection_hooks = WebsiteDataCollectionHooks()
            secondary = hooks if hooks is not None else NoOpScanHooks()
            self.hooks = CompositeScanHooks(self.collection_hooks, secondary)
        else:
            self.hooks = hooks if hooks is not None else NoOpScanHooks()

    def _export_collection(self) -> WebsiteCollectionResult | None:
        exporter = getattr(self.hooks, "export_observations", None)
        if not callable(exporter):
            return None
        exported = exporter()
        if isinstance(exported, WebsiteCollectionResult):
            return exported
        return None

    def _assess_collection(
        self, collection: WebsiteCollectionResult | None
    ) -> TrackerIntelligenceResult | None:
        """Assess a finished collection. No collection means the dataset was not applied.

        An assessment exception keeps the collected observations and returns no
        tracker result. The exception text is not logged.
        """
        if collection is None:
            return None
        try:
            return TrackerIntelligenceEngine().assess(collection)
        except Exception as exc:
            logger.warning(
                "Tracker assessment failed",
                extra={"extra_data": {"error_type": type(exc).__name__}},
            )
            return None

    @staticmethod
    def _collection_counts(collection: WebsiteCollectionResult | None) -> dict[str, int]:
        if collection is None:
            return {}
        return {
            "cookie_count": len(collection.cookies),
            "storage_count": len(collection.storage),
            "network_count": len(collection.network),
            "resource_count": len(collection.external_resources),
            "collector_error_count": len(collection.collector_errors),
        }

    @staticmethod
    def _tracker_counts(result: TrackerIntelligenceResult | None) -> dict[str, int]:
        if result is None:
            return {}
        return {
            "tracker_assessment_count": len(result.assessments),
            "known_tracker_count": result.counts.get("known_tracker", 0),
            "known_provider_count": result.counts.get("known_provider", 0),
            "unknown_domain_count": result.counts.get("unknown", 0),
            "not_assessed_count": result.counts.get("not_assessed", 0),
        }

    async def inspect_url(self, raw_url: str) -> ScanExecutionResult:
        """Validate target URL, open an isolated context, navigate safely, and clean up."""
        started = time.perf_counter()

        try:
            validated_target = self.url_validator.validate_url(raw_url)
            self.url_validator.verify_no_dns_rebinding(validated_target)
        except ScannerError as exc:
            logger.warning(
                "Target URL rejected before browser launch",
                extra={
                    "extra_data": redact_mapping(
                        {
                            "url": _sanitize_url_for_log(raw_url),
                            "error_code": exc.error_code,
                        }
                    )
                },
            )
            return ScanExecutionResult(
                scan_id="",
                status="BLOCKED" if isinstance(exc, BlockedTargetError) else "FAILED",
                requested_url=_sanitize_url_for_log(raw_url),
                duration_ms=round((time.perf_counter() - started) * 1000, 2),
                error_code=exc.error_code,
                error_message=exc.message,
            )

        context_state = ScanContext(target=validated_target, config=self.config)
        if self.collection_hooks is not None:
            self.collection_hooks.prepare_scan()
        fatal_error: ScannerError | None = None
        http_status: int | None = None
        final_url: str | None = None

        try:
            async with self.browser_manager.acquire_context(self.config) as browser_context:
                page = await browser_context.new_page()

                async def handle_route(route: Any) -> None:
                    nonlocal fatal_error
                    req = route.request
                    req_url = req.url
                    is_nav = bool(getattr(req, "is_navigation_request", lambda: False)())

                    try:
                        context_state.increment_request()
                        redirected_from = getattr(req, "redirected_from", None)
                        if redirected_from is not None:
                            context_state.record_redirect(req_url)

                        hop_target = self.url_validator.validate_url(req_url)
                        self.url_validator.verify_no_dns_rebinding(hop_target)
                        await self.hooks.on_request(context_state, req)
                        await route.continue_()
                    except (BlockedTargetError, ResourceLimitExceededError, ScannerError) as exc:
                        context_state.record_blocked(_sanitize_url_for_log(req_url), exc.message)
                        if is_nav and fatal_error is None:
                            fatal_error = exc
                        await route.abort("blockedbyclient")
                    except Exception:
                        context_state.record_blocked(
                            _sanitize_url_for_log(req_url), "Route validation failed."
                        )
                        if is_nav and fatal_error is None:
                            fatal_error = ScannerError("Request aborted due to validation failure.")
                        await route.abort("failed")

                async def handle_response(response: Any) -> None:
                    nonlocal fatal_error
                    try:
                        status_code = int(getattr(response, "status", 0) or 0)
                        headers = getattr(response, "headers", {}) or {}
                        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

                        # Validate HTTP redirect Location headers early without double-counting hops
                        if 300 <= status_code < 400 and "location" in lower_headers:
                            loc_url = urljoin(response.url, lower_headers["location"])
                            self.url_validator.validate_url(loc_url)

                        if "content-length" in lower_headers:
                            declared_size = int(lower_headers["content-length"])
                            context_state.add_response_bytes(declared_size)
                        else:
                            body_fn = getattr(response, "body", None)
                            if callable(body_fn):
                                body = await body_fn()
                                if body is not None:
                                    context_state.add_response_bytes(len(body))

                        await self.hooks.on_response(context_state, response)
                    except (BlockedTargetError, ResourceLimitExceededError) as exc:
                        if fatal_error is None:
                            fatal_error = exc
                    except Exception:
                        # Non-fatal telemetry parsing issue on a sub-response
                        pass

                await page.route("**/*", handle_route)
                page.on("response", handle_response)

                await self.hooks.on_before_navigate(context_state, page)
                timeout_seconds = (self.config.navigation_timeout_ms / 1000.0) + 2.0

                try:
                    nav_response = await asyncio.wait_for(
                        page.goto(
                            validated_target.normalized_url,
                            wait_until="domcontentloaded",
                            timeout=self.config.navigation_timeout_ms,
                        ),
                        timeout=timeout_seconds,
                    )
                except asyncio.TimeoutError as exc:
                    raise ScanTimeoutError(
                        f"Navigation exceeded timeout of {self.config.navigation_timeout_ms} ms."
                    ) from exc
                except Exception as exc:
                    if fatal_error is not None:
                        raise fatal_error from exc
                    if "timeout" in exc.__class__.__name__.lower() or "timeout" in str(exc).lower():
                        raise ScanTimeoutError(
                            f"Navigation exceeded timeout of {self.config.navigation_timeout_ms} ms."
                        ) from exc
                    raise ScannerError("Controlled navigation failed safely.") from exc

                if fatal_error is not None:
                    raise fatal_error

                if nav_response is not None:
                    http_status = getattr(nav_response, "status", None)

                final_url = getattr(page, "url", validated_target.normalized_url)
                if final_url:
                    final_target = self.url_validator.validate_url(final_url)
                    self.url_validator.verify_no_dns_rebinding(final_target)

                await self.hooks.on_after_navigate(context_state, page)

            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            collection = self._export_collection()
            tracker_intelligence = self._assess_collection(collection)
            logger.info(
                "Controlled navigation completed",
                extra={
                    "extra_data": redact_mapping(
                        {
                            "scan_id": str(context_state.scan_id),
                            "target": validated_target.hostname,
                            "http_status": http_status,
                            "request_count": context_state.request_count,
                            "duration_ms": duration_ms,
                            **self._collection_counts(collection),
                            **self._tracker_counts(tracker_intelligence),
                        }
                    )
                },
            )
            return ScanExecutionResult(
                scan_id=str(context_state.scan_id),
                status="COMPLETED",
                requested_url=_sanitize_url_for_log(validated_target.normalized_url),
                final_url=_sanitize_url_for_log(final_url) if final_url else None,
                http_status=http_status,
                redirect_chain=[_sanitize_url_for_log(u) for u in context_state.redirect_chain],
                blocked_requests=context_state.blocked_requests,
                request_count=context_state.request_count,
                total_bytes_received=context_state.total_bytes_received,
                duration_ms=duration_ms,
                collection=collection,
                tracker_intelligence=tracker_intelligence,
            )

        except ScannerError as exc:
            await self.hooks.on_error(context_state, exc)
            duration_ms = round((time.perf_counter() - started) * 1000, 2)
            collection = self._export_collection()
            tracker_intelligence = self._assess_collection(collection)
            status_label = "BLOCKED" if isinstance(exc, BlockedTargetError) else "FAILED"
            logger.warning(
                "Controlled scan terminated with safe scanner error",
                extra={
                    "extra_data": redact_mapping(
                        {
                            "scan_id": str(context_state.scan_id),
                            "status": status_label,
                            "error_code": exc.error_code,
                            "duration_ms": duration_ms,
                            **self._collection_counts(collection),
                            **self._tracker_counts(tracker_intelligence),
                        }
                    )
                },
            )
            return ScanExecutionResult(
                scan_id=str(context_state.scan_id),
                status=status_label,
                requested_url=_sanitize_url_for_log(validated_target.normalized_url),
                redirect_chain=[_sanitize_url_for_log(u) for u in context_state.redirect_chain],
                blocked_requests=context_state.blocked_requests,
                request_count=context_state.request_count,
                total_bytes_received=context_state.total_bytes_received,
                duration_ms=duration_ms,
                error_code=exc.error_code,
                error_message=exc.message,
                collection=collection,
                tracker_intelligence=tracker_intelligence,
            )
        finally:
            await self.hooks.on_cleanup(context_state)
