"""Focused tests for M2-T02 website data collectors.

These tests use in-memory Playwright doubles or direct collector calls.
They are not real-browser tests. Live Chromium coverage is separate and skips
when the browser binary is unavailable.
"""

import asyncio
import json
import logging
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import Any

import pytest
from pydantic import ValidationError

from app.scanner.base import ControlledWebsiteScanner
from app.scanner.browser_manager import PlaywrightBrowserManager
from app.scanner.collectors.cookies import CookieCollector
from app.scanner.collectors.errors import CollectorExecutionError
from app.scanner.collectors.lifecycle import WebsiteDataCollectionHooks
from app.scanner.collectors.network import NetworkCollector
from app.scanner.collectors.request_facts import read_request_attr
from app.scanner.collectors.resources import ResourceCollector
from app.scanner.collectors.storage import STORAGE_PROBE_JAVASCRIPT, StorageCollector
from app.scanner.config import ScanConfig
from app.scanner.party import classify_party
from app.scanner.redaction import redact_url
from app.scanner.url_security import URLSecurityValidator

JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)
PERSISTENT_EXPIRES = 1893456000


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def assert_no_secrets(blob: str, secrets: list[str]) -> None:
    for secret in secrets:
        assert secret not in blob, secret


def _dump(value: Any) -> str:
    if hasattr(value, "model_dump"):
        payload = value.model_dump(mode="json")
    else:
        payload = value
    return json.dumps(payload, default=str)


class RequestProbe:
    """Request double whose header and body accessors record every read."""

    def __init__(
        self,
        url: str,
        *,
        resource_type: str = "script",
        method: str = "GET",
        frame: Any = None,
        is_nav: bool = False,
        redirected_from: Any = None,
    ) -> None:
        self.url = url
        self.resource_type = resource_type
        self.method = method
        self.frame = frame
        self.redirected_from = redirected_from
        self._is_nav = is_nav
        self.sensitive_reads = 0

    def is_navigation_request(self) -> bool:
        return self._is_nav

    @property
    def headers(self) -> dict[str, str]:
        self.sensitive_reads += 1
        return {"authorization": "Bearer HEADERSECRET", "cookie": "sid=COOKIEHEADERSECRET"}

    @property
    def all_headers(self) -> dict[str, str]:
        self.sensitive_reads += 1
        return self.headers

    @property
    def post_data(self) -> str:
        self.sensitive_reads += 1
        return "password=BODYSECRET"

    def failure(self) -> dict[str, str]:
        return {"errorText": "net::ERR_CONNECTION_REFUSED token=FAILSECRET"}


class ResponseProbe:
    def __init__(self, request: RequestProbe, status: int) -> None:
        self.request = request
        self.status = status
        self.url = request.url
        self.sensitive_reads = 0
        self.headers = {"content-length": "16"}

    @property
    def all_headers(self) -> dict[str, str]:
        self.sensitive_reads += 1
        return {"set-cookie": "a=SETCOOKIESECRET", "authorization": "Bearer HEADERSECRET"}

    async def body(self) -> bytes:
        self.sensitive_reads += 1
        return b"RESPONSEBODYSECRET"

    async def text(self) -> str:
        self.sensitive_reads += 1
        return "RESPONSEBODYSECRET"


class FakeRoute:
    def __init__(self, request: RequestProbe) -> None:
        self.request = request
        self.continued = False
        self.aborted_reason: str | None = None

    async def continue_(self) -> None:
        self.continued = True

    async def abort(self, reason: str = "failed") -> None:
        self.aborted_reason = reason


class FakePage:
    def __init__(self, scenario: Any, context: "FakeContext") -> None:
        self._scenario = scenario
        self.context = context
        self._route_handler = None
        self._listeners: dict[str, list[Any]] = {}
        self.url = "https://example.com/privacy"
        self.frames = context.frames if context.frames is not None else [self]

    async def route(self, _pattern: str, handler: Any) -> None:
        self._route_handler = handler

    def on(self, event: str, handler: Any) -> None:
        self._listeners.setdefault(event, []).append(handler)

    async def emit(self, event: str, payload: Any) -> None:
        for handler in list(self._listeners.get(event, [])):
            result = handler(payload)
            if asyncio.iscoroutine(result):
                await result

    async def goto(self, url: str, **_kwargs: Any) -> Any:
        return await self._scenario(self, url)

    async def evaluate(self, *_args: Any, **_kwargs: Any) -> Any:
        if self.context.evaluate_impl is None:
            raise AttributeError("evaluate is not available")
        return await self.context.evaluate_impl(self, *_args)


class BadFrame:
    url = "https://other.example/embed?token=URLSECRET"

    async def evaluate(self, *_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("blocked CROSS_ORIGIN_SECRET")


class MainFrame:
    url = "https://example.com/privacy?token=URLSECRET"

    def __init__(self, probe: dict[str, Any]) -> None:
        self._probe = probe

    async def evaluate(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        return self._probe


class FakeContext:
    def __init__(self, scenario: Any) -> None:
        self._scenario = scenario
        self.closed = False
        self.frames: list[Any] | None = None
        self.cookie_jar: list[dict[str, Any]] = []
        self.evaluate_impl = None
        self.cookie_api = True

    def set_default_navigation_timeout(self, _ms: int) -> None:
        return None

    def set_default_timeout(self, _ms: int) -> None:
        return None

    async def new_page(self) -> FakePage:
        return FakePage(self._scenario, self)

    async def cookies(self) -> list[dict[str, Any]]:
        if not self.cookie_api:
            raise AttributeError("cookies missing COOKIEAPISECRET")
        return self.cookie_jar

    async def close(self) -> None:
        self.closed = True


class FakeBrowser:
    def __init__(self, scenario: Any) -> None:
        self._scenario = scenario
        self.contexts: list[FakeContext] = []
        self.closed = False

    async def new_context(self, **_kwargs: Any) -> FakeContext:
        context = FakeContext(self._scenario)
        self.contexts.append(context)
        return context

    async def close(self) -> None:
        self.closed = True


class FakePlaywrightCM:
    def __init__(self, scenario: Any) -> None:
        self.browser = FakeBrowser(scenario)
        self.stopped = False

    async def start(self) -> Any:
        cm = self

        class _PW:
            class _Chromium:
                async def launch(self, **_kwargs: Any) -> FakeBrowser:
                    return cm.browser

            chromium = _Chromium()

            async def stop(self) -> None:
                cm.stopped = True

        return _PW()


def _scanner(cm: FakePlaywrightCM, hooks: Any = None, **config: Any) -> tuple[ControlledWebsiteScanner, PlaywrightBrowserManager]:
    scan_config = ScanConfig(navigation_timeout_ms=5000, **config)
    manager = PlaywrightBrowserManager(scan_config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=scan_config,
        hooks=hooks,
    )
    return scanner, manager


def test_redact_url_strips_secrets_userinfo_and_opaque_payloads() -> None:
    redacted = redact_url(
        "https://user:URLPASSSECRET@cdn.example/pixel.gif?token=QUERYSECRET&utm_source=newsletter&author=ada"
    )
    assert redacted is not None
    assert "URLPASSSECRET" not in redacted
    assert "user:URLPASSSECRET" not in redacted
    assert "QUERYSECRET" not in redacted
    assert "token=REDACTED" in redacted
    assert "utm_source=newsletter" in redacted
    assert "author=ada" in redacted
    assert redact_url(f"https://cdn.example/q?q={JWT}") == "https://cdn.example/q?q=REDACTED"
    assert redact_url("https://cdn.example/app.js?session_id=SIDSECRET") == (
        "https://cdn.example/app.js?session_id=REDACTED"
    )
    opaque = redact_url("data:text/html,SECRETDATA")
    assert opaque == "data:[REDACTED]"
    assert opaque is not None and "SECRETDATA" not in opaque


def test_party_classification_does_not_merge_lookalike_hosts() -> None:
    assert classify_party("www.example.com", "example.com") == "first_party"
    assert classify_party(".example.com", "www.example.com") == "first_party"
    assert classify_party("www.example.co.uk", "example.co.uk") == "first_party"
    assert classify_party("a.co.uk", "b.co.uk") == "third_party"
    assert classify_party("notexample.com", "example.com") == "third_party"
    assert classify_party("ads.tracker.test", "example.com") == "third_party"
    assert classify_party(None, "example.com") == "unknown"
    assert classify_party("cdn.example.exampletld", "www.example.exampletld") == "third_party"


def test_cookie_metadata_flags_persistence_and_party_without_values() -> None:
    collector = CookieCollector()
    cookies = collector.collect_from_raw(
        [
            {
                "name": "sid",
                "value": "COOKIEVALUESECRET",
                "domain": ".example.com",
                "path": "/",
                "expires": -1,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Strict",
            },
            {
                "name": "prefs",
                "value": "COOKIEVALUESECRET2",
                "domain": ".example.com",
                "path": "/app",
                "expires": PERSISTENT_EXPIRES,
                "httpOnly": False,
                "secure": False,
                "sameSite": "Lax",
            },
            {
                "name": "_ga",
                "value": "COOKIEVALUESECRET3",
                "domain": ".tracker.test",
                "path": "/",
                "expires": PERSISTENT_EXPIRES,
                "httpOnly": False,
                "secure": True,
                "sameSite": "None",
            },
            {"name": "mystery", "value": "COOKIEVALUESECRET4", "domain": "example.com"},
        ],
        target_hostname="www.example.com",
        scan_id="scan-cookie",
    )
    by_name = {cookie.name: cookie for cookie in cookies}
    session = by_name["sid"]
    assert session.persistence_type == "session"
    assert session.expires_at is None
    assert session.secure == "true"
    assert session.http_only == "true"
    assert session.same_site == "Strict"
    assert session.party_type == "first_party"
    assert session.tracker_classification == "not_assessed"
    assert session.purpose is None
    assert session.scan_id == "scan-cookie"
    assert session.observed_at.tzinfo is not None

    persistent = by_name["prefs"]
    assert persistent.persistence_type == "persistent"
    assert persistent.expires_at is not None
    assert persistent.expires_at.year == 2030
    assert persistent.secure == "false"
    assert persistent.http_only == "false"
    assert persistent.same_site == "Lax"
    assert persistent.path == "/app"

    third = by_name["_ga"]
    assert third.party_type == "third_party"
    assert third.same_site == "None"
    assert third.tracker_classification == "not_assessed"
    assert "analytics" not in third.model_dump_json().lower()
    assert "doubleclick" not in third.model_dump_json().lower()

    unknown = by_name["mystery"]
    assert unknown.secure == "unknown"
    assert unknown.http_only == "unknown"
    assert unknown.same_site_status == "unavailable"
    assert unknown.persistence_type == "unknown"
    assert unknown.party_type == "first_party"

    blob = _dump(cookies) + "".join(repr(cookie) for cookie in cookies)
    assert_no_secrets(
        blob,
        ["COOKIEVALUESECRET", "COOKIEVALUESECRET2", "COOKIEVALUESECRET3", "COOKIEVALUESECRET4"],
    )
    assert "value" not in cookies[0].model_dump()
    with pytest.raises(ValidationError):
        type(cookies[0]).model_validate({**cookies[0].model_dump(), "value": "COOKIEVALUESECRET"})


def test_cookie_limit_and_missing_domain_stay_explicit() -> None:
    collector = CookieCollector(max_items=1)
    found = collector.collect_from_raw(
        [
            {"name": "one", "value": "SECRETONE", "domain": ".example.com", "expires": -1},
            {"name": "two", "value": "SECRETTWO", "domain": ".example.com", "expires": -1},
            {"value": "SECRETNONE"},
        ],
        target_hostname="example.com",
        scan_id=None,
    )
    assert len(found) == 1
    assert collector.truncated is True
    assert found[0].name == "one"
    missing = CookieCollector().collect_from_raw(
        [{"name": "orphan", "value": "ORPHANSECRET"}],
        target_hostname="example.com",
        scan_id=None,
    )[0]
    assert missing.domain_status == "unavailable"
    assert missing.party_type == "unknown"
    assert missing.path_status == "unavailable"
    assert "ORPHANSECRET" not in missing.model_dump_json()


def test_storage_probe_script_does_not_return_values() -> None:
    assert "valueLength" in STORAGE_PROBE_JAVASCRIPT
    assert "getItem" in STORAGE_PROBE_JAVASCRIPT
    assert "value: raw" not in STORAGE_PROBE_JAVASCRIPT
    assert "value:raw" not in STORAGE_PROBE_JAVASCRIPT


def test_storage_metadata_sensitive_keys_and_inaccessible_frames() -> None:
    collector = StorageCollector()
    observed_at = datetime.now(timezone.utc)
    parsed = collector.parse_probe(
        {
            "origin": "https://example.com",
            "localStorage": {
                "accessible": True,
                "error": None,
                "entries": [
                    {"key": "theme", "valueLength": 4, "value": "darkSECRETVALUE"},
                    {"key": "access_token", "valueLength": 11, "value": "TOKENSECRET"},
                    {"key": "author_name", "valueLength": 3, "value": "ada"},
                    {"key": "a" * 200, "valueLength": 1, "value": "LONGKEYSECRET"},
                    {"key": JWT, "valueLength": 2, "value": "JWTKEYSECRET"},
                    {"key": "theme", "valueLength": "SECRETLENGTH"},
                ],
            },
            "sessionStorage": {
                "accessible": True,
                "error": None,
                "entries": [{"key": "tab", "valueLength": 1, "value": "SESSIONVALUESECRET"}],
            },
        },
        frame_url="https://example.com/privacy?token=URLSECRET",
        target_url="https://example.com/privacy",
        target_hostname="example.com",
        scan_id="scan-storage",
        observed_at=observed_at,
    )
    local_keys = [
        item
        for item in parsed
        if item.storage_type == "local_storage" and item.entry_state == "key"
    ]
    themes = [item for item in local_keys if item.key_name == "theme"]
    assert any(item.value_length == 4 and item.key_name_sensitivity == "not_flagged" for item in themes)
    assert any(item.value_length is None for item in themes)
    assert all(item.value_collected is False and item.value_classification == "unknown" for item in themes)
    access_token = next(item for item in local_keys if item.key_name == "access_token")
    assert access_token.key_name_sensitivity == "sensitive"
    author = next(item for item in local_keys if item.key_name == "author_name")
    assert author.key_name_sensitivity == "not_flagged"
    assert any(item.key_name == "[REDACTED_KEY]" and item.key_name_status == "redacted" for item in local_keys)
    assert all(item.scan_id == "scan-storage" for item in parsed)
    assert all(item.origin == "https://example.com" for item in parsed)
    assert all(item.frame_url is not None and "URLSECRET" not in item.frame_url for item in parsed)
    session = next(item for item in parsed if item.storage_type == "session_storage")
    assert session.key_name == "tab"
    assert session.entry_state == "key"
    lengths = [item.value_length for item in parsed if item.key_name == "theme"]
    assert None in lengths

    blocked = collector.parse_probe(
        {
            "origin": "https://other.example",
            "localStorage": {"accessible": False, "error": "SecurityError", "entries": []},
            "sessionStorage": {"accessible": False, "error": "leak SECRETERROR", "entries": []},
        },
        frame_url="https://other.example/embed",
        target_url="https://example.com/",
        target_hostname="example.com",
        scan_id="scan-storage",
        observed_at=observed_at,
    )
    assert {item.storage_type for item in blocked} == {"local_storage", "session_storage"}
    assert all(item.entry_state == "inaccessible" and item.is_accessible is False for item in blocked)
    assert blocked[0].access_error == "SecurityError"
    assert blocked[1].access_error == "unreadable"

    empty = collector.parse_probe(
        {
            "origin": "https://example.com",
            "localStorage": {"accessible": True, "entries": []},
            "sessionStorage": {"accessible": True, "entries": []},
        },
        frame_url="https://example.com/",
        target_url="https://example.com/",
        target_hostname="example.com",
        scan_id=None,
        observed_at=observed_at,
    )
    assert all(item.entry_state == "empty" and item.is_accessible is True for item in empty)

    blob = _dump(parsed + blocked)
    assert_no_secrets(
        blob,
        [
            "darkSECRETVALUE",
            "TOKENSECRET",
            "LONGKEYSECRET",
            "JWTKEYSECRET",
            "SECRETLENGTH",
            "SESSIONVALUESECRET",
            "URLSECRET",
            "SECRETERROR",
            JWT,
            "a" * 200,
        ],
    )


def test_network_metadata_status_failure_and_header_isolation() -> None:
    blocked = RequestProbe("https://example.com/a.js")
    with pytest.raises(CollectorExecutionError):
        read_request_attr(blocked, "headers")
    assert blocked.sensitive_reads == 0

    frame = SimpleNamespace(url="https://example.com/page?token=URLSECRET")
    request = RequestProbe(
        "https://cdn.tracker.test/a.js?token=QUERYSECRET&utm_source=newsletter",
        resource_type="script",
        method="POST",
        frame=frame,
    )
    collector = NetworkCollector()
    observed = collector.observe_request(request, target_hostname="example.com", scan_id="scan-net")
    assert observed is not None
    assert observed.http_method == "POST"
    assert observed.resource_type == "script"
    assert observed.hostname == "cdn.tracker.test"
    assert observed.party_type == "third_party"
    assert observed.initiator_status == "observed"
    assert observed.initiator is not None and "URLSECRET" not in observed.initiator
    assert "QUERYSECRET" not in (observed.request_url or "")
    assert "token=REDACTED" in (observed.request_url or "")
    assert "utm_source=newsletter" in (observed.request_url or "")
    assert observed.response_observed is False
    assert observed.request_failed is False
    assert observed.status_code is None
    assert observed.personal_data_transmission == "not_determined"
    assert observed.headers_collected is False
    assert observed.cookies_collected is False
    assert observed.body_collected is False
    assert request.sensitive_reads == 0

    response = ResponseProbe(request, 204)
    updated = collector.observe_response(response, target_hostname="example.com", scan_id="scan-net")
    assert updated is observed
    assert observed.status_code == 204
    assert observed.response_observed is True
    assert response.sensitive_reads == 0

    failed = RequestProbe("https://cdn.tracker.test/fail.js", resource_type="script")
    failed_obs = collector.observe_request(failed, target_hostname="example.com", scan_id="scan-net")
    assert failed_obs is not None
    collector.mark_failed(failed, reason="net::ERR_CONNECTION_REFUSED token=FAILSECRET")
    assert failed_obs.request_failed is True
    assert failed_obs.failure_reason == "net::ERR_CONNECTION_REFUSED"
    assert failed_obs.status_code is None
    assert failed_obs.response_observed is False

    noisy = RequestProbe("https://cdn.tracker.test/noisy.js")
    noisy_obs = collector.observe_request(noisy, target_hostname="example.com", scan_id="scan-net")
    assert noisy_obs is not None
    collector.mark_failed(noisy, reason="token=SUPERSECRET exploded")
    assert noisy_obs.failure_reason == "request_failed"

    unseen = RequestProbe("http://169.254.169.254/latest/meta-data/?token=METADATASECRET")
    assert collector.mark_failed(unseen) is None
    assert all(item.request_url is None or "169.254.169.254" not in item.request_url for item in collector.observations)

    blob = _dump(collector.observations)
    assert_no_secrets(
        blob,
        ["QUERYSECRET", "URLSECRET", "HEADERSECRET", "COOKIEHEADERSECRET", "BODYSECRET", "FAILSECRET", "SUPERSECRET", "METADATASECRET", "RESPONSEBODYSECRET", "SETCOOKIESECRET"],
    )


def test_external_resources_keep_unknown_domains_unknown() -> None:
    collector = ResourceCollector()
    first_script = RequestProbe("https://example.com/app.js", resource_type="script")
    third_script = RequestProbe(
        "https://cdn.unrecognized-vendor.example/lib.js?api_key=APISECRET",
        resource_type="script",
    )
    stylesheet = RequestProbe("https://cdn.tracker.test/a.css", resource_type="stylesheet")
    third_image = RequestProbe("https://cdn.tracker.test/pixel.gif", resource_type="image")
    first_image = RequestProbe("https://example.com/logo.png", resource_type="image")
    document = RequestProbe("https://example.com/privacy", resource_type="document", is_nav=True)

    collected = [
        collector.observe_request(item, target_hostname="example.com", scan_id="scan-res")
        for item in (first_script, third_script, stylesheet, third_image, first_image, document)
    ]
    recorded = [item for item in collected if item is not None]
    by_type = {(item.resource_type, item.hostname): item for item in recorded}
    assert by_type[("script", "example.com")].party_type == "first_party"
    unknown = by_type[("script", "cdn.unrecognized-vendor.example")]
    assert unknown.party_type == "third_party"
    assert unknown.domain_identity == "unknown"
    assert unknown.tracking_assessment == "not_assessed"
    assert unknown.malicious_assessment == "not_assessed"
    assert "APISECRET" not in (unknown.resource_url or "")
    assert "api_key=REDACTED" in (unknown.resource_url or "")
    assert by_type[("stylesheet", "cdn.tracker.test")].party_type == "third_party"
    assert ("image", "cdn.tracker.test") in by_type
    assert ("image", "example.com") not in by_type
    assert ("document", "example.com") not in by_type
    blob = _dump(recorded)
    for fabricated in ("Google", "Facebook", "DoubleClick"):
        assert fabricated not in blob
    assert all(item.malicious_assessment == "not_assessed" for item in recorded)
    assert all(item.tracking_assessment == "not_assessed" for item in recorded)
    assert all(item.sensitive_reads == 0 for item in (first_script, third_script, stylesheet))


def _storage_probe() -> dict[str, Any]:
    return {
        "origin": "https://example.com",
        "localStorage": {
            "accessible": True,
            "entries": [
                {"key": "theme", "valueLength": 4, "value": "darkSECRETVALUE"},
                {"key": "access_token", "valueLength": 11, "value": "TOKENSECRET"},
            ],
        },
        "sessionStorage": {
            "accessible": True,
            "entries": [{"key": "tab", "valueLength": 1, "value": "SESSIONVALUESECRET"}],
        },
    }


def _cookie_jar() -> list[dict[str, Any]]:
    return [
        {
            "name": "sid",
            "value": "COOKIEVALUESECRET",
            "domain": ".example.com",
            "path": "/",
            "expires": -1,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Strict",
        },
        {
            "name": "prefs",
            "value": "COOKIEVALUESECRET2",
            "domain": ".example.com",
            "path": "/app",
            "expires": PERSISTENT_EXPIRES,
            "httpOnly": False,
            "secure": False,
            "sameSite": "Lax",
        },
        {
            "name": "tid",
            "value": "COOKIEVALUESECRET3",
            "domain": ".tracker.test",
            "path": "/",
            "expires": PERSISTENT_EXPIRES,
            "httpOnly": True,
            "secure": True,
            "sameSite": "None",
        },
        {"name": "mystery", "value": "COOKIEVALUESECRET4", "domain": "example.com"},
    ]


async def _rich_scenario(page: FakePage, url: str) -> ResponseProbe:
    page.url = url
    specs = [
        (url, "document", "GET", True, 200),
        ("https://example.com/app.js", "script", "GET", False, 200),
        ("https://cdn.tracker.test/lib.js?token=QUERYSECRET", "script", "GET", False, 200),
        ("https://cdn.tracker.test/a.css", "stylesheet", "GET", False, 200),
        ("https://cdn.tracker.test/pixel.gif", "image", "GET", False, 204),
        ("https://example.com/api?session_id=SIDSECRET", "fetch", "POST", False, 201),
        ("https://cdn.tracker.test/fail.js", "script", "GET", False, None),
    ]
    page.context.frames = [MainFrame(_storage_probe()), BadFrame()]
    page.frames = page.context.frames
    page.context.cookie_jar = _cookie_jar()
    frame = page.frames[0]
    last_response: ResponseProbe | None = None
    for req_url, resource_type, method, is_nav, status in specs:
        request = RequestProbe(
            req_url,
            resource_type=resource_type,
            method=method,
            is_nav=is_nav,
            frame=frame,
        )
        route = FakeRoute(request)
        await page._route_handler(route)
        assert route.continued is True
        if status is None:
            await page.emit("requestfailed", request)
        else:
            response = ResponseProbe(request, status)
            last_response = response
            await page.emit("response", response)
            assert response.sensitive_reads == 0
        assert request.sensitive_reads == 0
    assert last_response is not None
    return last_response


def test_scanner_collects_observations_and_keeps_secrets_out(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    cm = FakePlaywrightCM(_rich_scenario)
    scanner, manager = _scanner(cm)

    async def run() -> Any:
        result = await scanner.inspect_url("https://example.com/privacy?token=URLSECRET")
        await manager.close()
        return result

    result = asyncio.run(run())
    assert result.status == "COMPLETED"
    assert result.collection is not None
    collection = result.collection
    assert collection.scan_id == result.scan_id
    assert "URLSECRET" not in (result.requested_url or "")
    cookies = {item.name: item for item in collection.cookies}
    assert cookies["sid"].http_only == "true"
    assert cookies["sid"].secure == "true"
    assert cookies["sid"].persistence_type == "session"
    assert cookies["sid"].party_type == "first_party"
    assert cookies["prefs"].persistence_type == "persistent"
    assert cookies["tid"].party_type == "third_party"
    assert cookies["mystery"].secure == "unknown"
    assert all(item.tracker_classification == "not_assessed" for item in collection.cookies)
    assert all(item.purpose is None for item in collection.cookies)

    storage_keys = {item.key_name for item in collection.storage if item.entry_state == "key"}
    assert storage_keys == {"theme", "access_token", "tab"}
    token = next(item for item in collection.storage if item.key_name == "access_token")
    assert token.key_name_sensitivity == "sensitive"
    assert token.value_collected is False
    inaccessible = [item for item in collection.storage if item.entry_state == "inaccessible"]
    assert len(inaccessible) == 2
    assert all(item.access_error == "evaluation_failed" for item in inaccessible)

    network = {item.hostname: item for item in collection.network if item.resource_type == "script" and item.hostname}
    assert network["cdn.tracker.test"].party_type == "third_party"
    failed = next(item for item in collection.network if item.request_url and item.request_url.endswith("/fail.js"))
    assert failed.request_failed is True
    assert failed.status_code is None
    fetch = next(item for item in collection.network if item.resource_type == "fetch")
    assert fetch.http_method == "POST"
    assert fetch.status_code == 201
    assert fetch.response_observed is True
    assert "SIDSECRET" not in (fetch.request_url or "")
    assert any(item.resource_type == "script" and item.party_type == "first_party" for item in collection.external_resources)
    assert any(item.resource_type == "stylesheet" for item in collection.external_resources)
    assert any("Cross-origin frames" in note for note in collection.limitations)
    assert all(ctx.closed for ctx in cm.browser.contexts)

    blob = _dump(collection) + result.requested_url + (result.final_url or "") + (result.error_message or "")
    assert_no_secrets(
        blob + caplog.text,
        [
            "COOKIEVALUESECRET",
            "COOKIEVALUESECRET2",
            "COOKIEVALUESECRET3",
            "COOKIEVALUESECRET4",
            "darkSECRETVALUE",
            "TOKENSECRET",
            "SESSIONVALUESECRET",
            "QUERYSECRET",
            "SIDSECRET",
            "URLSECRET",
            "HEADERSECRET",
            "COOKIEHEADERSECRET",
            "BODYSECRET",
            "RESPONSEBODYSECRET",
            "CROSS_ORIGIN_SECRET",
        ],
    )


class ExplodingCookieCollector(CookieCollector):
    async def collect_from_page(self, *_args: Any, **_kwargs: Any) -> list[Any]:
        raise RuntimeError("EXPLODE_COOKIE_SECRET")


def test_partial_collection_keeps_other_results_and_closes_browser(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)
    cm = FakePlaywrightCM(_rich_scenario)
    hooks = WebsiteDataCollectionHooks(cookie_collector=ExplodingCookieCollector())
    scanner, manager = _scanner(cm, hooks=hooks)

    async def run() -> Any:
        result = await scanner.inspect_url("https://example.com/privacy")
        await manager.close()
        return result

    result = asyncio.run(run())
    assert result.status == "COMPLETED"
    assert result.collection is not None
    assert result.collection.cookies == []
    assert any(item.key_name == "theme" for item in result.collection.storage)
    assert result.collection.network
    assert result.collection.external_resources
    assert result.collection.collector_errors
    assert all(item.collector == "cookies" for item in result.collection.collector_errors)
    assert all(ctx.closed for ctx in cm.browser.contexts)
    assert cm.browser.closed is True
    blob = _dump(result.collection) + caplog.text
    assert "EXPLODE_COOKIE_SECRET" not in blob


async def _ok_scenario(page: FakePage, url: str) -> ResponseProbe:
    page.context.cookie_api = False
    request = RequestProbe(url, resource_type="document", is_nav=True)
    await page._route_handler(FakeRoute(request))
    response = ResponseProbe(request, 200)
    await page.emit("response", response)
    page.url = url
    return response


def test_missing_browser_collection_apis_do_not_fail_or_skip_cleanup() -> None:
    cm = FakePlaywrightCM(_ok_scenario)
    scanner, _manager = _scanner(cm)
    result = asyncio.run(scanner.inspect_url("https://example.com/privacy"))
    assert result.status == "COMPLETED"
    assert result.error_code is None
    assert result.collection is not None
    assert any(item.collector == "cookies" for item in result.collection.collector_errors)
    assert any(item.entry_state == "inaccessible" for item in result.collection.storage)
    assert "COOKIEAPISECRET" not in _dump(result.collection)
    assert all(ctx.closed for ctx in cm.browser.contexts)


def test_collection_can_be_disabled_without_changing_navigation() -> None:
    cm = FakePlaywrightCM(_ok_scenario)
    scan_config = ScanConfig(navigation_timeout_ms=5000)
    manager = PlaywrightBrowserManager(scan_config, playwright_factory=lambda: cm)
    scanner = ControlledWebsiteScanner(
        browser_manager=manager,
        url_validator=URLSecurityValidator(dns_resolver=_public_dns),
        config=scan_config,
        enable_collection=False,
    )
    result = asyncio.run(scanner.inspect_url("https://example.com/privacy"))
    assert result.status == "COMPLETED"
    assert result.http_status == 200
    assert result.collection is None
    assert all(ctx.closed for ctx in cm.browser.contexts)


async def _redirect_scenario(page: FakePage, url: str) -> None:
    initial = RequestProbe(url, resource_type="document", is_nav=True)
    initial_route = FakeRoute(initial)
    await page._route_handler(initial_route)
    assert initial_route.continued is True
    response = ResponseProbe(initial, 302)
    response.headers = {"location": "http://169.254.169.254/latest/meta-data/", "content-length": "0"}
    await page.emit("response", response)
    hop = RequestProbe(
        "http://169.254.169.254/latest/meta-data/",
        resource_type="document",
        is_nav=True,
        redirected_from=initial,
    )
    hop_route = FakeRoute(hop)
    await page._route_handler(hop_route)
    assert hop_route.aborted_reason == "blockedbyclient"
    raise RuntimeError("Navigation aborted")


def test_collection_hooks_do_not_weaken_ssrf_blocking() -> None:
    cm = FakePlaywrightCM(_redirect_scenario)
    scanner, _manager = _scanner(cm)
    result = asyncio.run(scanner.inspect_url("https://example.com/?token=secret123"))
    assert result.status == "BLOCKED"
    assert result.error_code == "blocked_target"
    assert "secret123" not in result.requested_url
    assert result.collection is not None
    assert "secret123" not in _dump(result.collection)
    assert "169.254.169.254" not in _dump(result.collection)
    assert all(ctx.closed for ctx in cm.browser.contexts)
