"""Evaluate M2-T02 observations against the tracker seed.

Storage keys are skipped. Cookie names are not used as tracker evidence.
The original observation objects are not modified.
"""

import uuid
from datetime import datetime, timezone

from app.intelligence.trackers.dataset import DEFAULT_DATASET, TrackerDataset
from app.intelligence.trackers.matching import DomainMatcher, hostname_assessment_input
from app.intelligence.trackers.models import (
    EXACT_MATCH_BASIS,
    EXACT_MATCH_CONFIDENCE,
    INTELLIGENCE_LIMITATIONS,
    NOT_ASSESSED_BASIS,
    NOT_ASSESSED_CONFIDENCE,
    SUBDOMAIN_MATCH_BASIS,
    SUBDOMAIN_MATCH_CONFIDENCE,
    UNKNOWN_BASIS,
    UNKNOWN_CONFIDENCE,
    TrackerAssessment,
    TrackerIntelligenceResult,
)
from app.scanner.observations import (
    CookieObservation,
    ExternalResourceObservation,
    NetworkRequestObservation,
    WebsiteCollectionResult,
)


class TrackerIntelligenceEngine:
    """Pure assessment engine. It does not open a database session."""

    def __init__(self, dataset: TrackerDataset | None = None) -> None:
        self.dataset = dataset or DEFAULT_DATASET
        self.matcher = DomainMatcher(self.dataset)

    def assess(self, collection: WebsiteCollectionResult) -> TrackerIntelligenceResult:
        """Assess cookies, network destinations, and external resources."""
        assessed_at = datetime.now(timezone.utc)
        assessments: list[TrackerAssessment] = []
        for index, cookie in enumerate(collection.cookies):
            assessments.append(self._assess_cookie(cookie, index, assessed_at))
        for index, request in enumerate(collection.network):
            assessments.append(self._assess_network(request, index, assessed_at))
        for index, resource in enumerate(collection.external_resources):
            assessments.append(self._assess_resource(resource, index, assessed_at))
        counts = {status: 0 for status in ("known_tracker", "known_provider", "unknown", "not_assessed")}
        for item in assessments:
            counts[item.classification_status] += 1
        return TrackerIntelligenceResult(
            dataset_version=self.dataset.version,
            dataset_updated_at=self.dataset.updated_at,
            assessments=assessments,
            limitations=list(INTELLIGENCE_LIMITATIONS),
            counts=counts,
        )

    def _assess_cookie(
        self,
        cookie: CookieObservation,
        index: int,
        assessed_at: datetime,
    ) -> TrackerAssessment:
        label = cookie.name if cookie.name_status == "observed" and cookie.name else str(index)
        reference = f"cookie:{index}:{label}"[:180]
        hostname = cookie.domain if cookie.domain_status == "observed" else None
        return self._assess_host(
            observed_hostname=hostname,
            observation_type="cookie",
            party_type=cookie.party_type,
            observation_reference=reference,
            assessed_at=assessed_at,
        )

    def _assess_network(
        self,
        request: NetworkRequestObservation,
        index: int,
        assessed_at: datetime,
    ) -> TrackerAssessment:
        return self._assess_host(
            observed_hostname=request.hostname,
            observation_type="network_request",
            party_type=request.party_type,
            observation_reference=f"network_request:{index}",
            assessed_at=assessed_at,
        )

    def _assess_resource(
        self,
        resource: ExternalResourceObservation,
        index: int,
        assessed_at: datetime,
    ) -> TrackerAssessment:
        return self._assess_host(
            observed_hostname=resource.hostname,
            observation_type="external_resource",
            party_type=resource.party_type,
            observation_reference=f"external_resource:{index}:{resource.resource_type}",
            assessed_at=assessed_at,
        )

    def _assess_host(
        self,
        *,
        observed_hostname: str | None,
        observation_type: str,
        party_type: str,
        observation_reference: str,
        assessed_at: datetime,
    ) -> TrackerAssessment:
        normalized, reason = hostname_assessment_input(observed_hostname)
        common = {
            "assessment_id": str(uuid.uuid4()),
            "observed_hostname": observed_hostname,
            "normalized_hostname": normalized,
            "observation_type": observation_type,
            "party_type": party_type if party_type in {"first_party", "third_party", "unknown"} else "unknown",
            "dataset_version": self.dataset.version,
            "observation_reference": observation_reference,
            "assessed_at": assessed_at,
        }
        if reason == "invalid_hostname":
            common["observed_hostname"] = None
            common["normalized_hostname"] = None
            return TrackerAssessment(
                **common,
                classification_status="not_assessed",
                detection_method="tracker_assessment_insufficient_input",
                confidence=NOT_ASSESSED_CONFIDENCE,
                confidence_basis=NOT_ASSESSED_BASIS,
                source_reference=f"dataset:{self.dataset.version}",
                match_kind="none",
            )
        if reason == "ok":
            hit = self.matcher.match(normalized)
        else:
            hit = None
        if hit is None:
            return TrackerAssessment(
                **common,
                classification_status="unknown",
                detection_method="tracker_dataset_no_match",
                confidence=UNKNOWN_CONFIDENCE,
                confidence_basis=UNKNOWN_BASIS,
                source_reference=f"dataset:{self.dataset.version}",
                match_kind="none",
            )
        if hit.match_kind == "exact_domain":
            confidence = EXACT_MATCH_CONFIDENCE
            basis = EXACT_MATCH_BASIS
            method = "tracker_dataset_exact_domain"
        else:
            confidence = SUBDOMAIN_MATCH_CONFIDENCE
            basis = SUBDOMAIN_MATCH_BASIS
            method = "tracker_dataset_explicit_subdomain"
        return TrackerAssessment(
            **common,
            matched_provider=hit.entry.provider_name,
            matched_category=hit.entry.category,
            classification_status=hit.entry.classification,
            detection_method=method,
            confidence=confidence,
            confidence_basis=basis,
            source_reference=hit.entry.evidence_source,
            match_kind=hit.match_kind,
        )
