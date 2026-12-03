"""Real Chromium check for M2-T02 collectors against a local page.

This test does not call ControlledWebsiteScanner.inspect_url. The scanner URL
validator blocks loopback targets, so the check drives Playwright directly and
feeds the same collector hooks. It skips when Chromium cannot be launched.
Mocked unit tests do not replace this check.
"""

import asyncio
import json
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import pytest

from app.scanner.browser_manager import PlaywrightBrowserManager
from app.scanner.collectors.lifecycle import WebsiteDataCollectionHooks
from app.scanner.config import ScanConfig
from app.scanner.context import ScanContext
from app.scanner.exceptions import ScannerError
from app.scanner.url_security import ValidatedTarget

LIVE_COOKIE_SECRET = "LIVECOOKIESECRET"
LIVE_COOKIE_SECRET_2 = "LIVECOOKIESECRET2"
LIVE_STORAGE_SECRET = "LIVESTORAGESECRET"
LIVE_PIXEL_SECRET = "LIVEPIXELSECRET"
LIVE_HTTPONLY_SECRET = "LIVEHTTPONLYSECRET"

_HTML = f"""<!DOCTYPE html>
<html>
<head>
  <link rel="stylesheet" href="/style.css" />
  <script src="/app.js"></script>
</head>
<body>
  <img src="/pixel.gif?token={LIVE_PIXEL_SECRET}&amp;utm_source=newsletter" alt="" />
  <script>
    document.cookie = "session_demo={LIVE_COOKIE_SECRET}; path=/; SameSite=Strict";
    document.cookie = "persistent_demo={LIVE_COOKIE_SECRET_2}; path=/account; max-age=3600; SameSite=Lax";
    localStorage.setItem("theme", "dark");
    localStorage.setItem("access_token", "{LIVE_STORAGE_SECRET}");
    sessionStorage.setItem("tab", "1");
  </script>
</body>
</html>
""".encode()

_PAGES = {
    "/": (200, _HTML, "text/html; charset=utf-8"),
    "/app.js": (200, b"window.__privacylensProbe = 1;", "text/javascript"),
    "/style.css": (200, b"body{color:#222}", "text/css"),
    "/pixel.gif": (200, b"GIF89a", "image/gif"),
    "/absent": (404, b"missing", "text/plain"),
}


def _handler() -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
            path = urlparse(self.path).path
            status, body, content_type = _PAGES.get(path, (404, b"", "text/plain"))
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            if path == "/":
                self.send_header(
                    "Set-Cookie",
                    f"http_only_demo={LIVE_HTTPONLY_SECRET}; Path=/; HttpOnly; SameSite=Lax",
                )
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, _format: str, *_args: object) -> None:
            return None

    return Handler


def test_real_chromium_collects_local_page_metadata() -> None:
    """Collector check on local Chromium. Skips when the browser cannot launch."""
    pytest.importorskip("playwright")
    try:
        asyncio.run(_run_live_collection())
    except ScannerError as exc:
        pytest.skip(f"Real Chromium verification pending: {exc.message}")


async def _run_live_collection() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler())
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    config = ScanConfig(navigation_timeout_ms=10000, max_requests=50)
    manager = PlaywrightBrowserManager(config)
    page_url = f"http://127.0.0.1:{port}/"
    try:
        try:
            await manager.start()
        except ScannerError as exc:
            pytest.skip(f"Real Chromium verification pending: {exc.message}")
        hooks = WebsiteDataCollectionHooks()
        target = ValidatedTarget(
            original_url=page_url,
            normalized_url=page_url,
            scheme="http",
            hostname="127.0.0.1",
            port=port,
            resolved_ips=("127.0.0.1",),
            validated_at=datetime.now(timezone.utc),
        )
        scan_context = ScanContext(target=target, config=config)
        responses: list[object] = []
        async with manager.acquire_context(config) as browser_context:
            page = await browser_context.new_page()

            async def handle_route(route: object) -> None:
                request = getattr(route, "request")
                await hooks.on_request(scan_context, request)
                await route.continue_()  # type: ignore[attr-defined]

            def on_response(response: object) -> None:
                responses.append(response)

            page.on("response", on_response)
            await page.route("**/*", handle_route)
            await page.goto(page_url, wait_until="load", timeout=10000)
            for response in responses:
                await hooks.on_response(scan_context, response)
            await hooks.on_after_navigate(scan_context, page)
        result = hooks.export_observations()
    finally:
        server.shutdown()
        server.server_close()
        await manager.close()

    blob = json.dumps(result.model_dump(mode="json"), default=str)
    for secret in (
        LIVE_COOKIE_SECRET,
        LIVE_COOKIE_SECRET_2,
        LIVE_STORAGE_SECRET,
        LIVE_PIXEL_SECRET,
        LIVE_HTTPONLY_SECRET,
    ):
        assert secret not in blob

    cookies = {item.name: item for item in result.cookies}
    assert "session_demo" in cookies
    assert cookies["session_demo"].persistence_type == "session"
    assert cookies["session_demo"].same_site == "Strict"
    assert "persistent_demo" in cookies
    assert cookies["persistent_demo"].persistence_type == "persistent"
    assert cookies["persistent_demo"].path == "/account"
    assert cookies["http_only_demo"].http_only == "true"
    assert cookies["http_only_demo"].same_site == "Lax"
    assert all(item.purpose is None for item in result.cookies)
    assert all(item.tracker_classification == "not_assessed" for item in result.cookies)

    keys = {item.key_name: item for item in result.storage if item.entry_state == "key"}
    assert keys["theme"].storage_type == "local_storage"
    assert keys["theme"].value_length == 4
    assert keys["theme"].value_collected is False
    assert keys["access_token"].key_name_sensitivity == "sensitive"
    assert keys["tab"].storage_type == "session_storage"

    pixel = next(item for item in result.network if item.request_url and "pixel.gif" in item.request_url)
    assert "token=REDACTED" in (pixel.request_url or "")
    assert pixel.party_type == "first_party"
    assert pixel.personal_data_transmission == "not_determined"
    assert pixel.headers_collected is False
    assert pixel.body_collected is False

    scripts = [item for item in result.external_resources if item.resource_type == "script"]
    styles = [item for item in result.external_resources if item.resource_type == "stylesheet"]
    assert any(item.party_type == "first_party" and item.hostname == "127.0.0.1" for item in scripts)
    assert any(item.party_type == "first_party" for item in styles)
    assert all(item.domain_identity == "unknown" for item in result.external_resources)
    assert all(item.tracking_assessment == "not_assessed" for item in result.external_resources)
    assert manager.active_contexts == 0

    from app.intelligence.trackers.engine import TrackerIntelligenceEngine

    assessed = TrackerIntelligenceEngine().assess(result)
    assert assessed.counts["known_tracker"] == 0
    assert all(item.classification_status == "unknown" for item in assessed.assessments)
    assert all(item.personal_data_transmission == "not_determined" for item in assessed.assessments)
    assert all(item.malicious_assessment == "not_assessed" for item in assessed.assessments)
