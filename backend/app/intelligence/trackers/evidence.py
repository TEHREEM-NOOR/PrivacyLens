"""Turn tracker assessments into validated evidence records.

Matches are INFERRED. Unmatched and insufficient hosts are UNKNOWN.
Collector observations are not rewritten, and user or website ids are not created.
"""

import uuid

from app.evidence.collector import BaseEvidenceCollector
from app.evidence.schemas import EvidenceCreate, EvidenceType, Platform, TargetType
from app.intelligence.trackers.models import TrackerAssessment

_MATCHED = frozenset({"known_tracker", "known_provider"})


class TrackerAssessmentEvidenceCollector(BaseEvidenceCollector):
    """Build EvidenceCreate records from an already assessed collection payload.

    ``target_id`` and ``scan_id`` come only from the caller. A missing collection
    yields an empty list. This collector does not insert rows.
    """

    collector_name = "privacylens_tracker_dataset"
    platform = Platform.WEB

    def collect(
        self,
        *,
        target_type: TargetType,
        target_id: uuid.UUID,
        scan_id: uuid.UUID | None,
        payload: dict[str, object],
    ) -> list[EvidenceCreate]:
        from app.intelligence.trackers.engine import TrackerIntelligenceEngine
        from app.scanner.observations import WebsiteCollectionResult

        raw_collection = payload.get("collection")
        if raw_collection is None:
            return []
        if isinstance(raw_collection, WebsiteCollectionResult):
            collection = raw_collection
        elif isinstance(raw_collection, dict):
            collection = WebsiteCollectionResult.model_validate(raw_collection)
        else:
            return []
        result = TrackerIntelligenceEngine().assess(collection)
        return assessments_to_evidence(
            result.assessments,
            target_type=target_type,
            target_id=target_id,
            scan_id=scan_id,
        )


def assessments_to_evidence(
    assessments: list[TrackerAssessment],
    *,
    target_type: TargetType,
    target_id: uuid.UUID,
    scan_id: uuid.UUID | None,
) -> list[EvidenceCreate]:
    """Validate each assessment through EvidenceCreate. Raises if a record is inconsistent."""
    return [
        _to_evidence(item, target_type=target_type, target_id=target_id, scan_id=scan_id)
        for item in assessments
    ]


def _to_evidence(
    assessment: TrackerAssessment,
    *,
    target_type: TargetType,
    target_id: uuid.UUID,
    scan_id: uuid.UUID | None,
) -> EvidenceCreate:
    matched = assessment.classification_status in _MATCHED
    evidence_type = EvidenceType.INFERRED if matched else EvidenceType.UNKNOWN
    host = assessment.normalized_hostname or assessment.observed_hostname or "unavailable"
    if assessment.classification_status == "known_tracker":
        title = f"Known tracker: {assessment.matched_provider}"
        description = (
            f"The hostname {host} matches {assessment.matched_provider} in tracker dataset "
            f"{assessment.dataset_version} by {assessment.detection_method}. "
            "This is an inference from the cited dataset entry. "
            "It does not show that personal data was transmitted and it is not a maliciousness finding."
        )
    elif assessment.classification_status == "known_provider":
        title = f"Known provider: {assessment.matched_provider}"
        description = (
            f"The hostname {host} matches {assessment.matched_provider} in tracker dataset "
            f"{assessment.dataset_version} by {assessment.detection_method}. "
            "The dataset classifies this service as a known provider rather than a tracker. "
            "The match does not show personal-data transmission or malicious behavior."
        )
    elif assessment.classification_status == "unknown":
        title = f"Unmatched domain: {host}"
        description = (
            f"The hostname {host} was compared with tracker dataset {assessment.dataset_version} "
            "and did not match an exact domain or an explicit subdomain rule. "
            "The domain stays unknown. A third-party request or script is not treated as tracking."
        )
    else:
        title = "Tracker assessment not completed"
        description = (
            "This observation did not include a usable hostname, so the tracker dataset was not applied. "
            "The result stays not assessed."
        )
    source_reference = assessment.source_reference or f"dataset:{assessment.dataset_version}"
    return EvidenceCreate(
        scan_id=scan_id,
        target_type=target_type,
        target_id=target_id,
        platform=Platform.WEB,
        evidence_category="tracker_assessment",
        evidence_type=evidence_type,
        title=title[:255],
        description=description[:4000],
        observed_value={
            "observed_hostname": assessment.observed_hostname,
            "normalized_hostname": assessment.normalized_hostname,
            "observation_type": assessment.observation_type,
            "party_type": assessment.party_type,
            "observation_reference": assessment.observation_reference,
        },
        normalized_value=f"{assessment.classification_status}:{host}"[:512],
        source="privacylens_tracker_dataset",
        source_reference=source_reference[:1024],
        detection_method=assessment.detection_method,
        confidence=assessment.confidence,
        observed_at=assessment.assessed_at,
        additional_metadata={
            "dataset_version": assessment.dataset_version,
            "matched_provider": assessment.matched_provider,
            "matched_category": assessment.matched_category,
            "classification_status": assessment.classification_status,
            "confidence_basis": assessment.confidence_basis,
            "match_kind": assessment.match_kind,
            "personal_data_transmission": assessment.personal_data_transmission,
            "malicious_assessment": assessment.malicious_assessment,
            "assessment_id": assessment.assessment_id,
        },
    )
