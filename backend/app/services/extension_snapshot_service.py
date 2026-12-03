"""Consent-gated ingest of browser-observed extension metadata.

This service does not resolve DNS, fetch the page, or launch a browser.
Party is origin equality (scheme, host, and port), matching the extension.
A third-party origin is not recorded as a tracker or as personal-data transmission.
"""

import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, NoReturn
from urllib.parse import urlparse

from sqlalchemy.exc import IntegrityError

from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType
from app.scanner.redaction import hostname_from_url, redact_url
from app.schemas.consent import ConsentCategory
from app.schemas.extension_snapshot import (
    SnapshotAcceptedResponse,
    SnapshotCounts,
    SnapshotCreate,
    SnapshotDetailResponse,
    SnapshotListResponse,
    SnapshotResourceResponse,
    SnapshotSummaryResponse,
)
from app.services.consent_service import ConsentService
from app.services.exceptions import ForbiddenError, NotFoundError, ValidationDomainError

logger = logging.getLogger("privacylens.extension_snapshots")

_SOURCE = "privacylens_browser_extension"
_DETECTION_METHOD = "browser_resource_timing"
_PAGE_CATEGORY = "browser_page"
_RESOURCE_CATEGORY = "browser_resource"
_PAGE_DESCRIPTION = (
    "Browser-observed page metadata from a user-triggered extension inspection. "
    "This record does not prove tracking or personal-data transmission."
)
_RESOURCE_DESCRIPTION = (
    "Browser-observed resource timing metadata. A third-party origin means the "
    "resource origin differed from the page origin. It does not prove tracking "
    "or personal-data transmission."
)
_FUTURE_SKEW = timedelta(hours=24)
_MAX_DOMAIN_LENGTH = 255
_MAX_ORIGIN_LENGTH = 512


class ExtensionSnapshotService:
    """Stores one inspection for the authenticated user when consent allows it."""

    def __init__(self, *, consents: ConsentService, targets: Any, snapshots: Any) -> None:
        self.consents = consents
        self.targets = targets
        self.snapshots = snapshots

    def submit(
        self, *, user_id: uuid.UUID, payload: SnapshotCreate
    ) -> tuple[SnapshotAcceptedResponse, bool]:
        self._require_sync_consent(user_id)
        prepared = _prepare_snapshot(payload)
        existing = self.snapshots.get_by_client_id(user_id, payload.client_snapshot_id)
        if existing is not None:
            self._log_replay(existing)
            return _accepted(existing, "already_stored"), False

        website = self._website_for_origin(
            user_id=user_id,
            page_url=prepared["page_url"],
            domain=prepared["domain"],
            page_origin=prepared["page_origin"],
            page_title=prepared["page_title"],
        )
        snapshot_id = uuid.uuid4()
        evidence = _evidence_payloads(
            snapshot_id=snapshot_id,
            website_id=website.id,
            prepared=prepared,
        )
        stored, created = self.snapshots.save(
            snapshot_id=snapshot_id,
            user_id=user_id,
            website_id=website.id,
            client_snapshot_id=payload.client_snapshot_id,
            page_url=prepared["page_url"],
            page_title=prepared["page_title"],
            page_origin=prepared["page_origin"],
            inspected_at=prepared["inspected_at"],
            first_party_resources=prepared["first_party_resources"],
            third_party_resources=prepared["third_party_resources"],
            omitted_resources=prepared["omitted_resources"],
            duplicate_resources=prepared["duplicate_resources"],
            third_party_origins=prepared["third_party_origins"],
            resources=prepared["resources"],
            evidence=evidence,
        )
        if created:
            logger.info(
                "Extension snapshot stored",
                extra={"extra_data": {"snapshot_id": str(stored.id), "host": prepared["domain"]}},
            )
            return _accepted(stored, "accepted"), True
        self._log_replay(stored)
        return _accepted(stored, "already_stored"), False

    def list_for_user(
        self, *, user_id: uuid.UUID, page: int, page_size: int
    ) -> SnapshotListResponse:
        rows, total = self.snapshots.list_owned(user_id, page=page, page_size=page_size)
        return SnapshotListResponse(
            items=[_summary(row) for row in rows],
            total=total,
            page=page,
            page_size=page_size,
        )

    def get_for_user(self, *, user_id: uuid.UUID, snapshot_id: uuid.UUID) -> SnapshotDetailResponse:
        row = self.snapshots.get_owned(user_id, snapshot_id)
        if row is None:
            raise NotFoundError("Snapshot not found.")
        return _detail(row)

    def _require_sync_consent(self, user_id: uuid.UUID) -> None:
        if self.consents.has_consent(user_id, ConsentCategory.BROWSER_DATA_SYNC):
            return
        logger.info(
            "Extension snapshot rejected",
            extra={"extra_data": {"reason": "consent"}},
        )
        raise ForbiddenError(
            "Browser data sync is not allowed. Grant BROWSER_DATA_SYNC before submitting a snapshot."
        )

    def _website_for_origin(
        self,
        *,
        user_id: uuid.UUID,
        page_url: str,
        domain: str,
        page_origin: str,
        page_title: str,
    ) -> Any:
        existing = self.targets.get_website_by_origin(user_id, page_origin)
        if existing is not None:
            return existing
        try:
            return self.targets.create_website(
                user_id=user_id,
                url=page_url,
                domain=domain,
                normalized_origin=page_origin,
                title=page_title or None,
            )
        except IntegrityError:
            session = getattr(self.targets, "db", None)
            if session is not None:
                session.rollback()
            existing = self.targets.get_website_by_origin(user_id, page_origin)
            if existing is None:
                raise
            return existing

    def _log_replay(self, snapshot: Any) -> None:
        logger.info(
            "Extension snapshot replay",
            extra={
                "extra_data": {
                    "snapshot_id": str(snapshot.id),
                    "origin": snapshot.page_origin,
                }
            },
        )


def _prepare_snapshot(payload: SnapshotCreate) -> dict[str, Any]:
    inspected_at = payload.inspected_at.astimezone(timezone.utc)
    if inspected_at > datetime.now(timezone.utc) + _FUTURE_SKEW:
        _log_rejection("inspected_at")
        raise ValidationDomainError("inspected_at cannot be more than 24 hours in the future.")

    page_url, page_origin, domain = _sanitize_page_url(payload.page_url)
    resources, omitted, duplicates = _collect_resources(page_origin, payload.resource_urls)
    third_party_origins = len(
        {item["origin"] for item in resources if item["party"] == "third_party"}
    )
    return {
        "page_url": page_url,
        "page_title": _clean_title(payload.page_title),
        "page_origin": page_origin,
        "domain": domain,
        "inspected_at": inspected_at,
        "resources": resources,
        "first_party_resources": sum(1 for item in resources if item["party"] == "first_party"),
        "third_party_resources": sum(1 for item in resources if item["party"] == "third_party"),
        "omitted_resources": omitted,
        "duplicate_resources": duplicates,
        "third_party_origins": third_party_origins,
    }


def _sanitize_page_url(raw_url: str) -> tuple[str, str, str]:
    if _bad_chars(raw_url):
        _reject_url("page_url")
    parsed = urlparse(raw_url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        _reject_url("page_url")
    if parsed.username or parsed.password:
        _log_rejection("page_url_credentials")
        raise ValidationDomainError("Page URLs with embedded credentials are not accepted.")

    redacted = redact_url(raw_url)
    origin = origin_from_http_url(redacted) if redacted else None
    domain = hostname_from_url(redacted)
    if (
        redacted is None
        or origin is None
        or domain is None
        or not redacted.startswith(("http://", "https://"))
        or len(domain) > _MAX_DOMAIN_LENGTH
        or len(origin) > _MAX_ORIGIN_LENGTH
    ):
        _reject_url("page_url")
    assert redacted is not None and origin is not None and domain is not None
    return redacted, origin, domain


def _collect_resources(
    page_origin: str, resource_urls: list[str]
) -> tuple[list[dict[str, str]], int, int]:
    kept: list[dict[str, str]] = []
    seen: set[str] = set()
    omitted = 0
    duplicates = 0
    for raw_url in resource_urls:
        sanitized = _sanitize_resource(page_origin, raw_url)
        if sanitized is None:
            omitted += 1
            continue
        if sanitized["sanitized_url"] in seen:
            duplicates += 1
            continue
        seen.add(sanitized["sanitized_url"])
        kept.append(sanitized)
    return kept, omitted, duplicates


def _sanitize_resource(page_origin: str, raw_url: str) -> dict[str, str] | None:
    if _bad_chars(raw_url):
        return None
    parsed = urlparse(raw_url.strip())
    if parsed.scheme.lower() not in {"http", "https"}:
        return None
    if parsed.username or parsed.password:
        return None
    redacted = redact_url(raw_url)
    origin = origin_from_http_url(redacted) if redacted else None
    domain = hostname_from_url(redacted)
    if (
        redacted is None
        or origin is None
        or domain is None
        or not redacted.startswith(("http://", "https://"))
        or len(domain) > _MAX_DOMAIN_LENGTH
        or len(origin) > _MAX_ORIGIN_LENGTH
        or len(redacted) > 2048
    ):
        return None
    party = "first_party" if origin == page_origin else "third_party"
    return {"origin": origin, "sanitized_url": redacted, "party": party}


def _evidence_payloads(
    *,
    snapshot_id: uuid.UUID,
    website_id: uuid.UUID,
    prepared: dict[str, Any],
) -> list[EvidenceCreate]:
    reference = f"extension_snapshot:{snapshot_id}"
    observed_at = prepared["inspected_at"]
    common = {
        "snapshot_id": str(snapshot_id),
        "personal_data_transmission": "not_determined",
        "tracker_assessment": "not_performed",
        "collection": "browser_resource_timing",
    }
    page = EvidenceCreate(
        scan_id=None,
        target_type=TargetType.WEBSITE,
        target_id=website_id,
        platform=Platform.BROWSER,
        evidence_category=_PAGE_CATEGORY,
        evidence_type=EvidenceType.OBSERVED,
        title="Browser-observed page",
        description=_PAGE_DESCRIPTION,
        observed_value={
            "page_origin": prepared["page_origin"],
            "sanitized_page_url": prepared["page_url"],
            "first_party_resources": prepared["first_party_resources"],
            "third_party_resources": prepared["third_party_resources"],
            "omitted_resources": prepared["omitted_resources"],
            "duplicate_resources": prepared["duplicate_resources"],
            "third_party_origins": prepared["third_party_origins"],
        },
        normalized_value=prepared["page_origin"],
        source=_SOURCE,
        source_reference=reference,
        detection_method=_DETECTION_METHOD,
        confidence=1.0,
        observed_at=observed_at,
        additional_metadata=common,
    )
    rows = [page]
    for resource in prepared["resources"]:
        rows.append(
            EvidenceCreate(
                scan_id=None,
                target_type=TargetType.WEBSITE,
                target_id=website_id,
                platform=Platform.BROWSER,
                evidence_category=_RESOURCE_CATEGORY,
                evidence_type=EvidenceType.OBSERVED,
                title="Browser-observed resource",
                description=_RESOURCE_DESCRIPTION,
                observed_value={
                    "origin": resource["origin"],
                    "sanitized_url": resource["sanitized_url"],
                    "party": resource["party"],
                },
                normalized_value=resource["origin"],
                source=_SOURCE,
                source_reference=reference,
                detection_method=_DETECTION_METHOD,
                confidence=1.0,
                observed_at=observed_at,
                additional_metadata={**common, "party": resource["party"]},
            )
        )
    return rows


def origin_from_http_url(url: str | None) -> str | None:
    """Return scheme://host[:port] for an already sanitized http(s) URL."""
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname
    display = f"[{host}]" if ":" in host else host
    port = parsed.port
    if port and not (
        (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)
    ):
        return f"{parsed.scheme}://{display}:{port}"
    return f"{parsed.scheme}://{display}"


def _clean_title(value: str) -> str:
    cleaned = "".join(ch for ch in value if ch in "\n\t" or ord(ch) >= 32)
    return " ".join(cleaned.split())[:200]


def _bad_chars(value: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 for ch in value)


def _log_rejection(reason: str) -> None:
    logger.info(
        "Extension snapshot rejected",
        extra={"extra_data": {"reason": reason}},
    )


def _reject_url(reason: str) -> NoReturn:
    _log_rejection(reason)
    raise ValidationDomainError("Only http and https page URLs can be submitted.")


def _counts_from(snapshot: Any) -> SnapshotCounts:
    return SnapshotCounts(
        first_party_resources=snapshot.first_party_resources,
        third_party_resources=snapshot.third_party_resources,
        omitted_resources=snapshot.omitted_resources,
        duplicate_resources=snapshot.duplicate_resources,
        third_party_origins=snapshot.third_party_origins,
    )


def _accepted(
    snapshot: Any, status: Literal["accepted", "already_stored"]
) -> SnapshotAcceptedResponse:
    return SnapshotAcceptedResponse(
        snapshot_id=snapshot.id,
        website_id=snapshot.website_id,
        status=status,
        inspected_at=snapshot.inspected_at,
        page_origin=snapshot.page_origin,
        counts=_counts_from(snapshot),
    )


def _summary(snapshot: Any) -> SnapshotSummaryResponse:
    return SnapshotSummaryResponse(
        snapshot_id=snapshot.id,
        page_title=snapshot.page_title,
        page_origin=snapshot.page_origin,
        inspected_at=snapshot.inspected_at,
        first_party_resources=snapshot.first_party_resources,
        third_party_resources=snapshot.third_party_resources,
    )


def _detail(snapshot: Any) -> SnapshotDetailResponse:
    rows = list(snapshot.resources)
    rows.sort(key=lambda item: (item.party, item.origin, item.sanitized_url))
    return SnapshotDetailResponse(
        snapshot_id=snapshot.id,
        website_id=snapshot.website_id,
        status="stored",
        inspected_at=snapshot.inspected_at,
        page_origin=snapshot.page_origin,
        page_title=snapshot.page_title,
        sanitized_page_url=snapshot.page_url,
        counts=_counts_from(snapshot),
        resources=[
            SnapshotResourceResponse(
                origin=item.origin,
                sanitized_url=item.sanitized_url,
                party=item.party,
            )
            for item in rows
        ],
    )
