"""Map scanner observations onto existing artifact and evidence fields.

Rows that would require a false default, such as an unknown Secure flag stored
as false or a missing cookie path stored as "/", are omitted. The omission is
counted. Cookie values, storage values, headers, and bodies are not fields on
the inputs and are not added here.
"""

import uuid
from dataclasses import dataclass, field
from datetime import datetime

from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType
from app.intelligence.trackers.dataset import DEFAULT_DATASET, TrackerDataset
from app.intelligence.trackers.evidence import assessments_to_evidence
from app.intelligence.trackers.matching import DomainMatcher
from app.intelligence.trackers.models import TrackerIntelligenceResult
from app.scanner.party import normalize_hostname
from app.scanner.redaction import redact_url
from app.scanner.observations import (
    CookieObservation,
    ExternalResourceObservation,
    NetworkRequestObservation,
    StorageObservation,
    WebsiteCollectionResult,
)

OBSERVATION_SOURCE = "privacylens_website_scanner"
TRACKER_SOURCE = "privacylens_tracker_dataset"
EXTERNAL_RESOURCE_TYPES = frozenset({"script", "stylesheet", "image", "font", "media"})


@dataclass
class PreparedScanRows:
    """Insert-ready field dictionaries and validated evidence payloads."""

    cookies: list[dict[str, object]] = field(default_factory=list)
    storage: list[dict[str, object]] = field(default_factory=list)
    network: list[dict[str, object]] = field(default_factory=list)
    evidence: list[EvidenceCreate] = field(default_factory=list)
    omitted_cookies: int = 0
    omitted_storage: int = 0
    omitted_network: int = 0


def _safe_request_url(raw_url: str | None) -> str | None:
    """Re-apply query redaction so persistence cannot store a secret parameter."""
    if raw_url is None:
        return None
    redacted = redact_url(raw_url)
    if redacted is None:
        return None
    return _clip(redacted, 2048)


def _clip(value: str | None, limit: int) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    return cleaned[:limit]


def _tri_bool(value: str) -> bool | None:
    if value == "true":
        return True
    if value == "false":
        return False
    return None


def _observed_evidence(
    *,
    scan_id: uuid.UUID,
    website_id: uuid.UUID,
    category: str,
    title: str,
    description: str,
    observed_value: dict[str, object],
    normalized_value: str,
    detection_method: str,
    observed_at: datetime,
    source_reference: str,
) -> EvidenceCreate:
    return EvidenceCreate(
        scan_id=scan_id,
        target_type=TargetType.WEBSITE,
        target_id=website_id,
        platform=Platform.WEB,
        evidence_category=category,
        evidence_type=EvidenceType.OBSERVED,
        title=title[:255],
        description=description[:4000],
        observed_value=observed_value,
        normalized_value=normalized_value[:512],
        source=OBSERVATION_SOURCE,
        source_reference=source_reference[:1024],
        detection_method=detection_method,
        confidence=1.0,
        observed_at=observed_at,
        additional_metadata={
            "record_kind": "browser_observation",
            "personal_data_transmission": "not_determined",
            "malicious_assessment": "not_assessed",
        },
    )


def prepare_scan_rows(
    *,
    scan_id: uuid.UUID,
    website_id: uuid.UUID,
    source_reference: str,
    collection: WebsiteCollectionResult | None,
    tracker_intelligence: TrackerIntelligenceResult | None,
    dataset: TrackerDataset | None = None,
) -> PreparedScanRows:
    """Build persistence payloads for one finished scan."""
    prepared = PreparedScanRows()
    if collection is None:
        return prepared

    matcher = DomainMatcher(dataset or DEFAULT_DATASET)
    reference = source_reference or f"scan:{scan_id}"

    for cookie in collection.cookies:
        mapped = _map_cookie(cookie, matcher)
        if mapped is None:
            prepared.omitted_cookies += 1
            continue
        prepared.cookies.append(mapped)
        prepared.evidence.append(
            _observed_evidence(
                scan_id=scan_id,
                website_id=website_id,
                category="cookie_metadata",
                title=f"Cookie metadata: {mapped['name']}",
                description=(
                    f"Browser cookie metadata for {mapped['name']} on {mapped['domain']}. "
                    "The cookie value was not collected. Secure, HttpOnly, and SameSite are "
                    "stored only when the browser reported them. This record does not classify "
                    "the cookie as a tracker."
                ),
                observed_value={
                    "name": mapped["name"],
                    "domain": mapped["domain"],
                    "path": mapped["path"],
                    "party_type": mapped["party_type"],
                    "persistence_type": mapped["persistence_type"],
                    "is_secure": mapped["is_secure"],
                    "is_http_only": mapped["is_http_only"],
                    "same_site": mapped["same_site"],
                },
                normalized_value=f"cookie:{mapped['domain']}:{mapped['name']}",
                detection_method="playwright_cookie_metadata",
                observed_at=cookie.observed_at,
                source_reference=reference,
            )
        )

    for item in collection.storage:
        mapped = _map_storage(item)
        if mapped is None:
            prepared.omitted_storage += 1
            continue
        prepared.storage.append(mapped)
        prepared.evidence.append(
            _observed_evidence(
                scan_id=scan_id,
                website_id=website_id,
                category="storage_metadata",
                title=f"Storage key metadata: {mapped['storage_type']}",
                description=(
                    "Browser storage key metadata. The stored value was not collected. "
                    "This record does not classify the key as a tracker."
                ),
                observed_value={
                    "storage_type": mapped["storage_type"],
                    "origin": mapped["origin"],
                    "key_name": mapped["key_name"],
                    "value_length": mapped["value_length"],
                    "value_classification": mapped["value_classification"],
                    "is_accessible": mapped["is_accessible"],
                },
                normalized_value=f"storage:{mapped['origin']}:{mapped['key_name']}",
                detection_method="playwright_storage_metadata",
                observed_at=item.observed_at,
                source_reference=reference,
            )
        )

    seen_urls: set[str] = set()
    for request in collection.network:
        mapped = _map_network(request, matcher)
        if mapped is None:
            prepared.omitted_network += 1
            continue
        seen_urls.add(str(mapped["request_url"]))
        prepared.network.append(mapped)
        prepared.evidence.append(_network_evidence(mapped, scan_id, website_id, request.observed_at, reference))

    for resource in collection.external_resources:
        mapped = _map_resource(resource, matcher)
        if mapped is None or str(mapped["request_url"]) in seen_urls:
            if mapped is None:
                prepared.omitted_network += 1
            continue
        seen_urls.add(str(mapped["request_url"]))
        prepared.network.append(mapped)
        prepared.evidence.append(
            _network_evidence(mapped, scan_id, website_id, resource.observed_at, reference)
        )

    if tracker_intelligence is not None:
        prepared.evidence.extend(
            assessments_to_evidence(
                tracker_intelligence.assessments,
                target_type=TargetType.WEBSITE,
                target_id=website_id,
                scan_id=scan_id,
            )
        )
    return prepared


def _map_cookie(cookie: CookieObservation, matcher: DomainMatcher) -> dict[str, object] | None:
    name = _clip(cookie.name, 255) if cookie.name_status in {"observed", "redacted"} else None
    domain = (
        _clip(normalize_hostname(cookie.domain), 255) if cookie.domain_status == "observed" else None
    )
    if name is None or domain is None:
        return None
    path = _clip(cookie.path, 512) if cookie.path_status == "observed" else None
    match = matcher.match(domain)
    return {
        "name": name,
        "domain": domain,
        "path": path,
        "expires_at": cookie.expires_at,
        "is_secure": _tri_bool(cookie.secure),
        "is_http_only": _tri_bool(cookie.http_only),
        "same_site": _clip(cookie.same_site, 32) if cookie.same_site_status == "observed" else None,
        "party_type": cookie.party_type,
        "persistence_type": cookie.persistence_type,
        "known_provider": match.entry.provider_name if match else None,
        "purpose": None,
        "classification_basis": (
            "tracker_dataset_exact_domain"
            if match and match.match_kind == "exact_domain"
            else "tracker_dataset_explicit_subdomain"
            if match
            else None
        ),
        "tracker_domain": match.entry.domain if match else None,
    }


def _map_storage(item: StorageObservation) -> dict[str, object] | None:
    if item.entry_state != "key" or item.value_length is None:
        return None
    key_name = _clip(item.key_name, 512)
    origin = _clip(item.origin, 512)
    if key_name is None or origin is None:
        return None
    return {
        "storage_type": item.storage_type,
        "origin": origin,
        "key_name": key_name,
        "value_length": int(item.value_length),
        "value_classification": _clip(item.value_classification, 64) or "unknown",
        "is_accessible": bool(item.is_accessible),
    }


def _map_network(
    request: NetworkRequestObservation, matcher: DomainMatcher
) -> dict[str, object] | None:
    url = _safe_request_url(request.request_url)
    host = _clip(normalize_hostname(request.hostname), 255)
    if url is None or host is None:
        return None
    match = matcher.match(host)
    return _network_fields(
        request_url=url,
        hostname=host,
        http_method=_clip(request.http_method, 16) or "GET",
        resource_type=_clip(request.resource_type, 64) or "other",
        status_code=request.status_code,
        party_type=request.party_type,
        category=match.entry.category if match else "unknown",
        tracker_domain=match.entry.domain if match else None,
    )


def _map_resource(
    resource: ExternalResourceObservation, matcher: DomainMatcher
) -> dict[str, object] | None:
    url = _safe_request_url(resource.resource_url)
    host = _clip(normalize_hostname(resource.hostname), 255)
    if url is None or host is None:
        return None
    match = matcher.match(host)
    resource_type = _clip(resource.resource_type, 64) or "other"
    return _network_fields(
        request_url=url,
        hostname=host,
        http_method="GET",
        resource_type=resource_type,
        status_code=None,
        party_type=resource.party_type,
        category=match.entry.category if match else "unknown",
        tracker_domain=match.entry.domain if match else None,
    )


def _network_fields(
    *,
    request_url: str,
    hostname: str,
    http_method: str,
    resource_type: str,
    status_code: int | None,
    party_type: str,
    category: str,
    tracker_domain: str | None,
) -> dict[str, object]:
    return {
        "request_url": request_url,
        "destination_domain": hostname,
        "resource_type": resource_type,
        "http_method": http_method,
        "status_code": status_code,
        "is_third_party": party_type == "third_party",
        "party_type": party_type,
        "category": category[:64],
        "tracker_domain": tracker_domain,
    }


def _network_evidence(
    mapped: dict[str, object],
    scan_id: uuid.UUID,
    website_id: uuid.UUID,
    observed_at: datetime,
    source_reference: str,
) -> EvidenceCreate:
    host = str(mapped["destination_domain"])
    return _observed_evidence(
        scan_id=scan_id,
        website_id=website_id,
        category="network_metadata",
        title=f"Network metadata: {host}",
        description=(
            f"Observed request metadata for {host}. Headers, cookies, and bodies were not collected. "
            "A request does not show that personal data was transmitted and does not by itself "
            "identify a tracker."
        ),
        observed_value={
            "request_url": mapped["request_url"],
            "destination_domain": host,
            "http_method": mapped["http_method"],
            "resource_type": mapped["resource_type"],
            "status_code": mapped["status_code"],
            "party_type": mapped["party_type"],
        },
        normalized_value=f"network:{host}:{mapped['resource_type']}",
        detection_method="playwright_network_metadata",
        observed_at=observed_at,
        source_reference=source_reference,
    )
