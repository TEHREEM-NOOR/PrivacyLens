"""Reusable Playwright browser manager with bounded concurrency and isolated contexts."""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from app.scanner.config import ScanConfig
from app.scanner.exceptions import ScannerError

logger = logging.getLogger("privacylens.scanner.browser")

DEFAULT_CHROMIUM_ARGS = [
    "--disable-background-networking",
    "--disable-background-timer-throttling",
    "--disable-client-side-phishing-detection",
    "--disable-default-apps",
    "--disable-extensions",
    "--disable-sync",
    "--metrics-recording-only",
    "--no-first-run",
    "--mute-audio",
]


def _default_playwright_factory() -> Any:
    from playwright.async_api import async_playwright

    return async_playwright()


class PlaywrightBrowserManager:
    """Manages a headless Chromium instance and isolated per-scan browser contexts."""

    def __init__(
        self,
        config: ScanConfig | None = None,
        *,
        playwright_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.config = config or ScanConfig()
        self._playwright_factory = playwright_factory or _default_playwright_factory
        self._semaphore = asyncio.Semaphore(self.config.max_concurrency)
        self._lock = asyncio.Lock()
        self._playwright_cm: Any = None
        self._playwright: Any = None
        self._browser: Any = None
        self._active_contexts: int = 0

    @property
    def is_started(self) -> bool:
        return self._browser is not None

    @property
    def active_contexts(self) -> int:
        return self._active_contexts

    async def start(self) -> None:
        """Lazily start Playwright and launch a headless Chromium browser."""
        async with self._lock:
            if self._browser is not None:
                return
            try:
                self._playwright_cm = self._playwright_factory()
                self._playwright = await self._playwright_cm.start()
                self._browser = await self._playwright.chromium.launch(
                    headless=self.config.headless,
                    args=DEFAULT_CHROMIUM_ARGS,
                )
                logger.info(
                    "Playwright Chromium browser launched",
                    extra={"extra_data": {"headless": self.config.headless}},
                )
            except Exception as exc:
                await self._cleanup_browser_handles()
                raise ScannerError(
                    "Unable to start Playwright Chromium browser. Ensure Chromium is installed."
                ) from exc

    async def close(self) -> None:
        """Shutdown browser and Playwright cleanly."""
        async with self._lock:
            await self._cleanup_browser_handles()

    async def _cleanup_browser_handles(self) -> None:
        browser = self._browser
        playwright = self._playwright
        self._browser = None
        self._playwright = None
        self._playwright_cm = None

        if browser is not None:
            try:
                await browser.close()
            except Exception:
                logger.warning("Error while closing Playwright browser handle")
        if playwright is not None:
            try:
                await playwright.stop()
            except Exception:
                logger.warning("Error while stopping Playwright runtime")

    @asynccontextmanager
    async def acquire_context(
        self, scan_config: ScanConfig | None = None
    ) -> AsyncIterator[Any]:
        """Acquire a concurrency slot and yield an isolated incognito-style BrowserContext."""
        effective = scan_config or self.config
        await self._semaphore.acquire()
        context: Any = None
        try:
            await self.start()
            context = await self._browser.new_context(
                viewport={
                    "width": effective.viewport_width,
                    "height": effective.viewport_height,
                },
                user_agent=effective.user_agent,
                ignore_https_errors=False,
                accept_downloads=False,
                java_script_enabled=True,
                service_workers="block",
            )
            context.set_default_navigation_timeout(effective.navigation_timeout_ms)
            context.set_default_timeout(effective.navigation_timeout_ms)
            self._active_contexts += 1
            yield context
        finally:
            if context is not None:
                try:
                    await context.close()
                except Exception:
                    logger.warning("Failed to close isolated browser context cleanly")
                finally:
                    self._active_contexts = max(0, self._active_contexts - 1)
            self._semaphore.release()

    async def __aenter__(self) -> "PlaywrightBrowserManager":
        await self.start()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()
