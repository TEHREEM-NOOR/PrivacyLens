"""Extract request metadata without reading headers, cookies, or bodies."""

from dataclasses import dataclass
from typing import Any

from app.scanner.collectors.errors import CollectorExecutionError
from app.scanner.observations import normalize_method, normalize_resource_type
from app.scanner.party import PartyType, classify_party
from app.scanner.redaction import hostname_from_url, redact_url, sanitize_failure_reason

# Names the collectors are allowed to read from a Playwright request.
# Headers, cookies, and post data are intentionally absent.
_ALLOWED_REQUEST_ATTRS = frozenset(
    {
        "url",
        "method",
        "resource_type",
        "frame",
        "is_navigation_request",
        "failure",
    }
)

_ALLOWED_RESPONSE_ATTRS = frozenset({"url", "status", "request"})


def read_request_attr(request: Any, name: str) -> Any:
    """Read one allowlisted request attribute. Missing attributes become None."""
    if name not in _ALLOWED_REQUEST_ATTRS:
        raise CollectorExecutionError("Unsupported request attribute.")
    try:
        return getattr(request, name)
    except Exception:
        return None


def read_response_attr(response: Any, name: str) -> Any:
    """Read one allowlisted response attribute. Bodies and headers are not allowlisted."""
    if name not in _ALLOWED_RESPONSE_ATTRS:
        raise CollectorExecutionError("Unsupported response attribute.")
    try:
        return getattr(response, name)
    except Exception:
        return None


@dataclass(frozen=True)
class RequestFacts:
    """Redacted facts shared by the network and external-resource collectors."""

    request_url: str | None
    hostname: str | None
    http_method: str
    resource_type: str
    initiator: str | None
    initiator_status: str
    party_type: PartyType
    is_navigation: bool | None


def _initiator(request: Any) -> tuple[str | None, str]:
    frame = read_request_attr(request, "frame")
    if frame is None:
        return None, "unavailable"
    try:
        frame_url = getattr(frame, "url", None)
    except Exception:
        return None, "unavailable"
    redacted = redact_url(frame_url if isinstance(frame_url, str) else None)
    if not redacted:
        return None, "unavailable"
    return redacted, "observed"


def _is_navigation(request: Any) -> bool | None:
    value = read_request_attr(request, "is_navigation_request")
    if callable(value):
        try:
            return bool(value())
        except Exception:
            return None
    if isinstance(value, bool):
        return value
    return None


def extract_request_facts(request: Any, *, target_hostname: str | None) -> RequestFacts:
    """Build redacted request facts. This does not read headers or body payloads."""
    raw_url = read_request_attr(request, "url")
    request_url = redact_url(raw_url if isinstance(raw_url, str) else None)
    hostname = hostname_from_url(request_url)
    initiator, initiator_status = _initiator(request)
    return RequestFacts(
        request_url=request_url,
        hostname=hostname,
        http_method=normalize_method(read_request_attr(request, "method")),
        resource_type=normalize_resource_type(read_request_attr(request, "resource_type")),
        initiator=initiator,
        initiator_status=initiator_status if initiator_status == "observed" else "unavailable",
        party_type=classify_party(hostname, target_hostname),
        is_navigation=_is_navigation(request),
    )


def failure_text(request: Any) -> str | None:
    """Read a Playwright failure code without retaining the raw failure payload."""
    failure = read_request_attr(request, "failure")
    info: Any = failure
    if callable(failure):
        try:
            info = failure()
        except Exception:
            return None
    if isinstance(info, dict):
        text = info.get("errorText")
        return sanitize_failure_reason(text)
    if isinstance(info, str):
        return sanitize_failure_reason(info)
    return None


def should_collect_resource(facts: RequestFacts) -> bool:
    """Select scripts, stylesheets, and third-party resources.

    A first-party document navigation is the page itself and is left to the
    network collector. Selection is not a tracking or maliciousness judgment.
    """
    if facts.resource_type in {"script", "stylesheet"}:
        return True
    if facts.party_type != "third_party":
        return False
    return facts.resource_type in {
        "document",
        "image",
        "media",
        "font",
        "texttrack",
        "xhr",
        "fetch",
        "eventsource",
        "websocket",
        "manifest",
        "ping",
        "other",
        "cspviolationreport",
        "preflight",
        "unknown",
    }
