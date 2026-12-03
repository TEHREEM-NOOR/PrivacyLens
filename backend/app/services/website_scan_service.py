"""Authenticated website scan orchestration.

The scan runs inside the request. There is no background worker. URL checks use
the M2-T01 validator before a website or scan row is created, and the scanner
checks the URL again. The user id always comes from the caller, never from a
request body.
"""

import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import datetime, timezone
from urllib.parse import urlparse

from app.evidence.schemas import EvidenceResponse
from app.repositories.artifact_repository import ArtifactRepository, external_resource_types
from app.repositories.target_repository import TargetRepository
from app.scanner.base import ScanExecutionResult
from app.scanner.exceptions import BlockedTargetError, InvalidTargetURLError
from app.scanner.url_security import URLSecurityValidator
from app.schemas.scans import (
    CookieObservationResponse,
    NetworkObservationResponse,
    StorageObservationResponse,
    TrackerAssessmentResponse,
)
from app.schemas.targets import ScanResponse
from app.services.exceptions import DomainError, NotFoundError, ValidationDomainError
from app.services.scan_persistence import prepare_scan_rows
from app.services.target_service import to_scan_response

logger = logging.getLogger("privacylens.scans")

ScanRunner = Callable[[str], Awaitable[ScanExecutionResult]]
_SECRET_MARKERS = ("bearer ", "token=", "cookie=", "authorization:", "password=")


async def run_controlled_website_scan(url: str) -> ScanExecutionResult:
    """Execute the existing controlled scanner. Imported lazily to keep tests light."""
    from app.scanner.base import ControlledWebsiteScanner

    return await ControlledWebsiteScanner().inspect_url(url)


def public_error_message(message: str | None, *, fallback: str) -> str:
    """Return a short error string that does not repeat credential-like text."""
    if not message:
        return fallback
    text = " ".join(message.split())
    lowered = text.lower()
    if any(marker in lowered for marker in _SECRET_MARKERS):
        return fallback
    return text[:500]


class WebsiteScanService:
    """Creates an owned website scan and stores the observations that fit the schema."""

    def __init__(
        self,
        *,
        targets: TargetRepository,
        artifacts: ArtifactRepository,
        scanner: ScanRunner | None = None,
        url_validator: URLSecurityValidator | None = None,
    ) -> None:
        self.targets = targets
        self.artifacts = artifacts
        self.scanner = scanner or run_controlled_website_scan
        self.url_validator = url_validator or URLSecurityValidator()

    async def start_scan(self, *, user_id: uuid.UUID, raw_url: str) -> ScanResponse:
        try:
            validated = self.url_validator.validate_url(raw_url)
        except InvalidTargetURLError as exc:
            raise ValidationDomainError(exc.message) from exc
        except BlockedTargetError as exc:
            raise DomainError(public_error_message(exc.message, fallback="This URL is blocked.")) from exc

        domain, origin = _origin_from_validated(validated.normalized_url)
        website = self.targets.get_website_by_origin(user_id, origin)
        if website is None:
            website = self.targets.create_website(
                user_id=user_id,
                url=validated.normalized_url[:2048],
                domain=domain[:255],
                normalized_origin=origin[:512],
                title=None,
            )

        scan = self.targets.create_scan(
            user_id=user_id,
            target_type="WEBSITE",
            target_id=website.id,
            scan_type="website_privacy",
            status="PENDING",
            summary_metrics={"website_domain": domain, "website_url": validated.normalized_url[:2048]},
        )
        scan.status = "RUNNING"
        scan.started_at = _now()
        self.targets.save_scan(scan)
        logger.info(
            "Website scan started",
            extra={"extra_data": {"scan_id": str(scan.id), "host": domain}},
        )

        try:
            result = await self.scanner(validated.normalized_url)
        except Exception as exc:
            logger.warning(
                "Website scan failed",
                extra={"extra_data": {"scan_id": str(scan.id), "error_type": type(exc).__name__}},
            )
            scan.status = "FAILED"
            scan.error_message = "The website scan failed before results could be collected."
            scan.completed_at = _now()
            self.targets.save_scan(scan)
            return to_scan_response(scan)

        if not isinstance(result, ScanExecutionResult):
            scan.status = "FAILED"
            scan.error_message = "The website scan returned an unexpected result."
            scan.completed_at = _now()
            self.targets.save_scan(scan)
            return to_scan_response(scan)

        status = _final_status(result)
        summary = _summary(domain, validated.normalized_url, result, status)
        scan.status = status
        scan.completed_at = _now()
        scan.summary_metrics = summary
        scan.error_message = _status_error(result, status)
        try:
            prepared = prepare_scan_rows(
                scan_id=scan.id,
                website_id=website.id,
                source_reference=validated.normalized_url[:1024],
                collection=result.collection,
                tracker_intelligence=result.tracker_intelligence,
            )
            summary["omitted_cookies"] = prepared.omitted_cookies
            summary["omitted_storage"] = prepared.omitted_storage
            summary["omitted_network"] = prepared.omitted_network
            summary["persisted_cookies"] = len(prepared.cookies)
            summary["persisted_storage"] = len(prepared.storage)
            summary["persisted_network"] = len(prepared.network)
            scan.summary_metrics = summary
            self.artifacts.replace_scan_results(
                user_id=user_id,
                scan_id=scan.id,
                website_id=website.id,
                cookies=prepared.cookies,
                storage=prepared.storage,
                network=prepared.network,
                evidence=prepared.evidence,
            )
            self.artifacts.commit()
        except Exception as exc:
            logger.warning(
                "Website scan persistence failed",
                extra={"extra_data": {"scan_id": str(scan.id), "error_type": type(exc).__name__}},
            )
            self.artifacts.rollback()
            scan.status = "FAILED"
            scan.error_message = "Scan results could not be stored."
            scan.completed_at = _now()
            self.targets.save_scan(scan)
        return to_scan_response(scan)

    def require_scan(self, *, user_id: uuid.UUID, scan_id: uuid.UUID):
        scan = self.targets.get_scan_owned(user_id, scan_id)
        if scan is None:
            raise NotFoundError("Scan record not found.")
        return scan

    def list_cookies(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        self.require_scan(user_id=user_id, scan_id=scan_id)
        items, total = self.artifacts.list_cookies(
            user_id=user_id, scan_id=scan_id, page=page, page_size=page_size
        )
        return [CookieObservationResponse.model_validate(item) for item in items], total

    def list_storage(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        self.require_scan(user_id=user_id, scan_id=scan_id)
        items, total = self.artifacts.list_storage(
            user_id=user_id, scan_id=scan_id, page=page, page_size=page_size
        )
        return [StorageObservationResponse.model_validate(item) for item in items], total

    def list_network(
        self,
        *,
        user_id: uuid.UUID,
        scan_id: uuid.UUID,
        page: int,
        page_size: int,
        resources_only: bool = False,
    ):
        self.require_scan(user_id=user_id, scan_id=scan_id)
        items, total = self.artifacts.list_network(
            user_id=user_id,
            scan_id=scan_id,
            page=page,
            page_size=page_size,
            resource_types=external_resource_types() if resources_only else None,
        )
        return [NetworkObservationResponse.model_validate(item) for item in items], total

    def list_assessments(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        self.require_scan(user_id=user_id, scan_id=scan_id)
        items, total = self.artifacts.list_evidence(
            user_id=user_id,
            scan_id=scan_id,
            page=page,
            page_size=page_size,
            category="tracker_assessment",
        )
        return [_assessment(item) for item in items], total

    def list_evidence(self, *, user_id: uuid.UUID, scan_id: uuid.UUID, page: int, page_size: int):
        self.require_scan(user_id=user_id, scan_id=scan_id)
        items, total = self.artifacts.list_evidence(
            user_id=user_id, scan_id=scan_id, page=page, page_size=page_size
        )
        return [EvidenceResponse.model_validate(item) for item in items], total


def to_paginated(items: list, total: int, page: int, page_size: int) -> dict[str, object]:
    return {"items": items, "total": total, "page": page, "page_size": page_size}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _origin_from_validated(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise ValidationDomainError("Website URL must include a host.")
    port = parsed.port
    if port and not ((parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)):
        origin = f"{parsed.scheme}://{hostname}:{port}"
    else:
        origin = f"{parsed.scheme}://{hostname}"
    return hostname, origin


def _final_status(result: ScanExecutionResult) -> str:
    if result.status == "BLOCKED":
        return "BLOCKED"
    if result.status == "FAILED":
        return "FAILED"
    if result.status != "COMPLETED":
        return "FAILED"
    collection = result.collection
    incomplete = collection is None or result.tracker_intelligence is None
    if collection is not None and (collection.collector_errors or any(collection.truncated.values())):
        incomplete = True
    return "PARTIALLY_COMPLETED" if incomplete else "COMPLETED"


def _status_error(result: ScanExecutionResult, status: str) -> str | None:
    if status == "COMPLETED":
        return None
    if status == "PARTIALLY_COMPLETED":
        return "The scan finished with incomplete collection or tracker assessment."
    if result.error_code == "scan_timeout":
        return public_error_message(result.error_message, fallback="The scan timed out.")
    if status == "BLOCKED":
        return public_error_message(result.error_message, fallback="The scanner blocked this target.")
    return public_error_message(result.error_message, fallback="The website scan did not complete.")


def _summary(domain: str, url: str, result: ScanExecutionResult, status: str) -> dict[str, object]:
    collection = result.collection
    intelligence = result.tracker_intelligence
    counts = intelligence.counts if intelligence is not None else {}
    return {
        "website_domain": domain,
        "website_url": url[:2048],
        "final_url": (result.final_url or "")[:2048] or None,
        "http_status": result.http_status,
        "duration_ms": result.duration_ms,
        "request_count": result.request_count,
        "scanner_status": result.status,
        "scan_status": status,
        "cookie_count": len(collection.cookies) if collection else 0,
        "storage_count": len(collection.storage) if collection else 0,
        "network_count": len(collection.network) if collection else 0,
        "resource_count": len(collection.external_resources) if collection else 0,
        "collector_error_count": len(collection.collector_errors) if collection else 0,
        "known_tracker_count": int(counts.get("known_tracker", 0)),
        "known_provider_count": int(counts.get("known_provider", 0)),
        "unknown_domain_count": int(counts.get("unknown", 0)),
        "not_assessed_count": int(counts.get("not_assessed", 0)),
        "dataset_version": intelligence.dataset_version if intelligence else None,
        "tracker_assessment_status": "completed" if intelligence is not None else "not_completed",
        "personal_data_transmission": "not_determined",
        "collection_limitations": list(collection.limitations[:12]) if collection else [],
    }


def _assessment(record) -> TrackerAssessmentResponse:
    metadata = record.additional_metadata or {}
    observed = record.observed_value if isinstance(record.observed_value, dict) else {}
    return TrackerAssessmentResponse(
        id=record.id,
        evidence_type=record.evidence_type,
        classification_status=str(metadata.get("classification_status") or "unknown"),
        observed_hostname=observed.get("observed_hostname"),
        normalized_hostname=observed.get("normalized_hostname"),
        observation_type=observed.get("observation_type"),
        party_type=observed.get("party_type"),
        matched_provider=metadata.get("matched_provider"),
        matched_category=metadata.get("matched_category"),
        detection_method=record.detection_method,
        confidence=float(record.confidence),
        confidence_basis=metadata.get("confidence_basis"),
        dataset_version=metadata.get("dataset_version"),
        source_reference=record.source_reference,
        observation_reference=observed.get("observation_reference"),
        observed_at=record.observed_at,
        personal_data_transmission=str(metadata.get("personal_data_transmission") or "not_determined"),
        malicious_assessment=str(metadata.get("malicious_assessment") or "not_assessed"),
    )
