"""Typed website-scan observations.

These models are the M2-T02 collection result. They align with the existing
cookie, storage, and network artifact fields. The scan API persists the rows
that fit those tables once a scan has an authenticated owner and website.

Cookie values, storage values, request headers, and bodies are not fields.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict

from app.scanner.redaction import sanitize_error_name

TriState = Literal["true", "false", "unknown"]
PartyType = Literal["first_party", "third_party", "unknown"]
PersistenceType = Literal["session", "persistent", "unknown"]
Availability = Literal["observed", "unavailable", "redacted"]

COLLECTION_LIMITATIONS: tuple[str, ...] = (
    "Cross-origin frames and browser security policies can prevent reading localStorage and sessionStorage. Inaccessible frames are recorded as inaccessible and do not fail the scan.",
    "Cookie values are never collected. Storage values are never collected; only keys, origin, and value length are kept. Sensitive key names are flagged, and key names that look like secrets are redacted.",
    "Authorization headers, cookie headers, other request headers, and request or response bodies are never collected.",
    "Sensitive query parameters (tokens, keys, credentials, session identifiers) are redacted. URL userinfo and fragments are removed. data, blob, javascript, and file URLs are not stored.",
    "A network request or external script is an observed load. It does not prove that personal data was transmitted, that the resource is a tracker, or that the resource is malicious.",
    "Unknown domains stay unknown. This collector does not assign vendor identity, cookie purpose, or tracker labels.",
    "First-party and third-party labels use hostname comparison with a limited public-suffix list. A missing host is unknown. An unrecognized suffix is not folded into a guessed parent domain.",
    "Service workers are blocked by the scanner foundation, so requests issued only from a service worker are not observed.",
    "Collection stops at configured limits. Truncation is a collector limit, not a finding about the site.",
)


class CookieObservation(BaseModel):
    """Metadata for one browser-context cookie. The cookie value is not a field."""

    model_config = ConfigDict(extra="forbid")

    observation_kind: Literal["cookie"] = "cookie"
    name: str | None
    name_status: Availability
    domain: str | None
    domain_status: Availability
    path: str | None
    path_status: Availability
    expires_at: datetime | None
    secure: TriState
    http_only: TriState
    same_site: str | None
    same_site_status: Literal["observed", "unavailable"]
    persistence_type: PersistenceType
    party_type: PartyType
    tracker_classification: Literal["not_assessed"] = "not_assessed"
    purpose: Literal[None] = None
    observed_at: datetime
    scan_id: str | None = None
    target_hostname: str | None = None
    source: Literal["playwright_browser_context_cookies"] = "playwright_browser_context_cookies"


class StorageObservation(BaseModel):
    """Metadata for one storage key or an explicit access result. Values are not stored."""

    model_config = ConfigDict(extra="forbid")

    observation_kind: Literal["storage"] = "storage"
    storage_type: Literal["local_storage", "session_storage"]
    key_name: str | None
    key_name_status: Availability
    key_name_sensitivity: Literal["sensitive", "not_flagged", "redacted", "unknown"]
    origin: str | None
    frame_url: str | None
    target_url: str | None
    target_hostname: str | None
    scan_id: str | None
    observed_at: datetime
    is_accessible: bool
    entry_state: Literal["key", "empty", "inaccessible"]
    value_length: int | None
    value_collected: Literal[False] = False
    value_classification: Literal["unknown"] = "unknown"
    access_error: str | None = None
    source: Literal["playwright_page_storage_probe"] = "playwright_page_storage_probe"


class NetworkRequestObservation(BaseModel):
    """One observed request. Headers, cookies, and bodies are not fields."""

    model_config = ConfigDict(extra="forbid")

    observation_kind: Literal["network_request"] = "network_request"
    request_url: str | None
    hostname: str | None
    http_method: str
    resource_type: str
    initiator: str | None
    initiator_status: Literal["observed", "unavailable"]
    party_type: PartyType
    status_code: int | None = None
    response_observed: bool = False
    request_failed: bool = False
    failure_reason: str | None = None
    observed_at: datetime
    scan_id: str | None = None
    target_hostname: str | None = None
    personal_data_transmission: Literal["not_determined"] = "not_determined"
    headers_collected: Literal[False] = False
    cookies_collected: Literal[False] = False
    body_collected: Literal[False] = False
    category: Literal["not_assessed"] = "not_assessed"
    source: Literal["playwright_request_lifecycle"] = "playwright_request_lifecycle"


class ExternalResourceObservation(BaseModel):
    """Metadata for a script, stylesheet, or other external resource.

    domain_identity stays unknown. Tracking and malicious labels are not assessed.
    """

    model_config = ConfigDict(extra="forbid")

    observation_kind: Literal["external_resource"] = "external_resource"
    resource_url: str | None
    hostname: str | None
    resource_type: str
    party_type: PartyType
    observed_at: datetime
    scan_id: str | None = None
    target_hostname: str | None = None
    domain_identity: Literal["unknown"] = "unknown"
    tracking_assessment: Literal["not_assessed"] = "not_assessed"
    malicious_assessment: Literal["not_assessed"] = "not_assessed"
    source: Literal["playwright_resource_request"] = "playwright_resource_request"


class CollectorFailureRecord(BaseModel):
    """Sanitized notice that one collector operation failed and others were kept."""

    model_config = ConfigDict(extra="forbid")

    collector: Literal["cookies", "storage", "network", "resources", "lifecycle"]
    operation: str
    error_type: str
    message: str


class WebsiteCollectionResult(BaseModel):
    """Partial-friendly bundle of observations from one controlled page scan."""

    model_config = ConfigDict(extra="forbid")

    scan_id: str | None
    target_url: str | None
    target_hostname: str | None
    cookies: list[CookieObservation]
    storage: list[StorageObservation]
    network: list[NetworkRequestObservation]
    external_resources: list[ExternalResourceObservation]
    collector_errors: list[CollectorFailureRecord]
    truncated: dict[str, bool]
    limitations: list[str]


def as_tristate(value: object) -> TriState:
    """Map a real boolean to true/false. Any other value stays unknown."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return "unknown"


def read_flag(entry: dict[str, object], *keys: str) -> TriState:
    """Read the first present cookie flag. A missing key stays unknown."""
    for key in keys:
        if key in entry:
            return as_tristate(entry[key])
    return "unknown"


def normalize_same_site(value: object) -> tuple[str | None, Literal["observed", "unavailable"]]:
    """Keep Strict, Lax, and None. Anything else is unavailable rather than copied through."""
    if not isinstance(value, str):
        return None, "unavailable"
    mapped = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(value.strip().lower())
    if mapped is None:
        return None, "unavailable"
    return mapped, "observed"


def normalize_status_code(value: object) -> int | None:
    """Keep an HTTP status integer. Booleans and out-of-range values are unavailable."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if 100 <= value <= 599:
        return value
    return None


def normalize_method(value: object) -> str:
    """Return an observed HTTP method, or UNKNOWN when the method was not available."""
    if not isinstance(value, str):
        return "UNKNOWN"
    method = value.strip().upper()
    if method in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}:
        return method
    return "UNKNOWN"


_RESOURCE_TYPES = frozenset(
    {
        "document",
        "stylesheet",
        "image",
        "media",
        "font",
        "script",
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
)


def normalize_resource_type(value: object) -> str:
    """Return a known Playwright resource type, or unknown."""
    if not isinstance(value, str):
        return "unknown"
    lowered = value.strip().lower()
    if lowered in _RESOURCE_TYPES:
        return lowered
    return "unknown"


def safe_access_error(value: object, *, fallback: str) -> str:
    """Return a safe storage-access error label."""
    return sanitize_error_name(value) or fallback
