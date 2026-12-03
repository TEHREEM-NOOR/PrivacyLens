"""Unit tests for PlaywrightBrowserManager and ControlledWebsiteScanner (controlled fakes)."""

import asyncio
from typing import Any

from app.scanner.base import ControlledWebsiteScanner
from app.scanner.browser_manager import PlaywrightBrowserManager
from app.scanner.config import ScanConfig
from app.scanner.hooks import NoOpScanHooks
from app.scanner.url_security import URLSecurityValidator


class FakeRoute:
    def __init__(self, url: str, *, is_nav: bool = True, redirected_from: Any = None) -> None:
        self.request = type(
            "FakeRequest",
            (),
            {
                "url": url,
                "is_navigation_request": lambda _self: is_nav,
                "redirected_from": redirected_from,
            },
        )()
        self.continued = False
        self.aborted_reason: str | None = None

    async def continue_(self) -> None:
        self.continued = True

    async def abort(self, reason: str = "failed") -> None:
        self.aborted_reason = reason


class FakeResponse:
    def __init__(
        self,
        url: str,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body_bytes: bytes = b"ok",
    ) -> None:
        self.url = url
        self.status = status
        self.headers = headers or {"content-length": str(len(body_bytes))}
        self._body = body_bytes

    async def body(self) -> bytes:
        return self._body


class FakePage:
    def __init__(self, scenario) -> None:
        self._scenario = scenario
        self._route_handler = None
        self._listeners: dict[str, list[Any]] = {}
        self.url = "https://example.com/"

    async def route(self, _pattern: str, handler) -> None:
        self._route_handler = handler

    def on(self, event: str, handler) -> None:
        self._listeners.setdefault(event, []).append(handler)

    async def goto(self, url: str, **_kwargs):
        return await self._scenario(self, url)


class FakeContext:
    def __init__(self, scenario) -> None:
        self._scenario = scenario
        self.closed = False
        self.nav_timeout = None
        self.default_timeout = None

    def set_default_navigation_timeout(self, ms: int) -> None:
        self.nav_timeout = ms

    def set_default_timeout(self, ms: int) -> None:
        self.default_timeout = ms

    async def new_page(self) -> FakePage:
        return FakePage(self._scenario)

    async def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self, scenario) -> None:
        self._scenario = scenario
        self.contexts: list[FakeContext] = []
        self.closed = False

    async def new_context(self, **_kwargs) -> FakeContext:
        ctx = FakeContext(self._scenario)
        self.contexts.append(ctx)
        return ctx

    async def close(self) -> None:
        self.closed = True


class FakePlaywrightCM:
    def __init__(self, scenario) -> None:
        self.browser = FakeBrowser(scenario)
        self.stopped = False

    async def start(self):
        cm = self

        class _PW:
            class _Chromium:
                async def launch(self, **_kwargs):
                    return cm.browser

            chromium = _Chromium()

            async def stop(self):
                cm.stopped = True

        return _PW()


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_browser_manager_concurrency_isolation_and_cleanup():
    async def scenario(page: FakePage, url: str):
        await asyncio.sleep(0.05)
        return FakeResponse(url, status=200)

    cm = FakePlaywrightCM(scenario)
    config = ScanConfig(max_concurrency=2, navigation_timeout_ms=5000)

    async def runner():
        manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
        peak_active = 0

        async def use_one():
            nonlocal peak_active
            async with manager.acquire_context() as ctx:
                peak_active = max(peak_active, manager.active_contexts)
                assert ctx.nav_timeout == 5000
                await asyncio.sleep(0.03)

        await asyncio.gather(use_one(), use_one(), use_one(), use_one())
        assert peak_active <= 2
        assert manager.active_contexts == 0
        assert len(cm.browser.contexts) == 4
        assert all(ctx.closed for ctx in cm.browser.contexts)

        await manager.close()
        assert cm.browser.closed is True
        assert cm.stopped is True

    asyncio.run(runner())


def test_scanner_blocks_redirect_to_private_ip_and_cleans_up():
    async def redirect_scenario(page: FakePage, url: str):
        initial_route = FakeRoute(url, is_nav=True)
        await page._route_handler(initial_route)
        assert initial_route.continued is True

        # Simulated redirect response + redirected navigation to cloud metadata IP
        resp = FakeResponse(
            url,
            status=302,
            headers={"location": "http://169.254.169.254/latest/meta-data/"},
        )
        for handler in page._listeners.get("response", []):
            await handler(resp)

        hop_route = FakeRoute(
            "http://169.254.169.254/latest/meta-data/",
            is_nav=True,
            redirected_from=initial_route.request,
        )
        await page._route_handler(hop_route)
        assert hop_route.aborted_reason == "blockedbyclient"
        raise RuntimeError("Navigation aborted")

    cm = FakePlaywrightCM(redirect_scenario)
    config = ScanConfig(navigation_timeout_ms=3000)
    manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=config,
    )

    result = asyncio.run(scanner.inspect_url("https://example.com/?token=secret123"))
    assert result.status == "BLOCKED"
    assert result.error_code == "blocked_target"
    assert len(result.blocked_requests) >= 1
    assert "secret123" not in result.requested_url
    assert all(ctx.closed for ctx in cm.browser.contexts)


def test_scanner_enforces_timeout_and_closes_context():
    async def slow_scenario(_page: FakePage, _url: str):
        await asyncio.sleep(3.5)
        return FakeResponse("https://example.com/")

    cm = FakePlaywrightCM(slow_scenario)
    config = ScanConfig(navigation_timeout_ms=1000)
    manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=config,
    )

    result = asyncio.run(scanner.inspect_url("https://example.com/"))
    assert result.status == "FAILED"
    assert result.error_code == "scan_timeout"
    assert all(ctx.closed for ctx in cm.browser.contexts)


def test_scanner_handles_playwright_timeout_exception_safely():
    class PlaywrightTimeoutError(Exception):
        pass

    async def timeout_scenario(_page: FakePage, _url: str):
        raise PlaywrightTimeoutError("Timeout 1000ms exceeded")

    cm = FakePlaywrightCM(timeout_scenario)
    config = ScanConfig(navigation_timeout_ms=1000)
    manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=config,
    )

    result = asyncio.run(scanner.inspect_url("https://example.com/"))
    assert result.status == "FAILED"
    assert result.error_code == "scan_timeout"
    assert all(ctx.closed for ctx in cm.browser.contexts)


def test_scanner_enforces_request_and_byte_limits_and_calls_hooks():
    hook_events: list[str] = []

    class RecordingHooks(NoOpScanHooks):
        async def on_before_navigate(self, context, page):
            hook_events.append("before")

        async def on_request(self, context, request):
            hook_events.append("request")

        async def on_response(self, context, response):
            hook_events.append("response")

        async def on_after_navigate(self, context, page):
            hook_events.append("after")

        async def on_cleanup(self, context):
            hook_events.append("cleanup")

    async def heavy_scenario(page: FakePage, url: str):
        r1 = FakeRoute(url, is_nav=True)
        await page._route_handler(r1)
        assert r1.continued is True

        # Exceed max_response_bytes (1024 bytes configured below)
        big_resp = FakeResponse(url, status=200, headers={"content-length": "5000"})
        for handler in page._listeners.get("response", []):
            await handler(big_resp)

        # Second request exceeds max_requests=1
        r2 = FakeRoute("https://example.com/tracker.js", is_nav=False)
        await page._route_handler(r2)
        assert r2.aborted_reason == "blockedbyclient"
        return big_resp

    cm = FakePlaywrightCM(heavy_scenario)
    config = ScanConfig(max_requests=1, max_response_bytes=1024, max_total_bytes=2048)
    manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=config,
        hooks=RecordingHooks(),
    )

    result = asyncio.run(scanner.inspect_url("https://example.com/"))
    assert result.status == "FAILED"
    assert result.error_code == "resource_limit_exceeded"
    assert "before" in hook_events
    assert "cleanup" in hook_events


def test_scanner_completes_clean_navigation():
    async def ok_scenario(page: FakePage, url: str):
        r1 = FakeRoute(url, is_nav=True)
        await page._route_handler(r1)
        resp = FakeResponse(url, status=200, headers={"content-length": "512"})
        for handler in page._listeners.get("response", []):
            await handler(resp)
        page.url = url
        return resp

    cm = FakePlaywrightCM(ok_scenario)
    config = ScanConfig()
    manager = PlaywrightBrowserManager(config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=config,
    )

    result = asyncio.run(scanner.inspect_url("https://example.com/privacy"))
    assert result.status == "COMPLETED"
    assert result.http_status == 200
    assert result.request_count == 1
    assert result.total_bytes_received == 512
    assert all(ctx.closed for ctx in cm.browser.contexts)
