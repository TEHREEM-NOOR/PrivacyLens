"""Assessment records produced from M2-T02 observations.

These records do not replace collector observations. A dataset match is an
inference about the hostname, not a measurement of tracking behavior.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ClassificationStatus = Literal["known_tracker", "known_provider", "unknown", "not_assessed"]
ObservationType = Literal["cookie", "network_request", "external_resource"]
PartyType = Literal["first_party", "third_party", "unknown"]

# Confidence is fixed by match type so scores are not tuned per vendor.
# Exact equality is higher than an explicit subdomain rule because the host
# itself is listed. Neither value is 1.0: a domain match does not observe a
# tracking action or personal-data transmission.
# Unknown and not_assessed stay at or below 0.5 so they can be UNKNOWN evidence.
EXACT_MATCH_CONFIDENCE = 0.9
SUBDOMAIN_MATCH_CONFIDENCE = 0.8
UNKNOWN_CONFIDENCE = 0.4
NOT_ASSESSED_CONFIDENCE = 0.2

EXACT_MATCH_BASIS = (
    "The normalized hostname is exactly equal to a vendor-documented dataset domain. "
    "Confidence is 0.9 rather than 1.0 because the match identifies that service and "
    "does not observe a tracking action or personal-data transmission."
)
SUBDOMAIN_MATCH_BASIS = (
    "The hostname is a subdomain of a dataset domain whose entry explicitly sets "
    "match_subdomains. Confidence is 0.8, below an exact listing, because this "
    "hostname is not written out verbatim. It still does not observe personal-data transmission."
)
UNKNOWN_BASIS = (
    "The matcher compared the normalized hostname with every exact domain and every "
    "explicit subdomain rule and found no hit. The domain stays unknown. Confidence "
    "is 0.4 so an UNKNOWN evidence record does not claim a strong conclusion."
)
NOT_ASSESSED_BASIS = (
    "The observation did not include a usable hostname, so the dataset was not applied. "
    "Confidence is 0.2."
)

INTELLIGENCE_LIMITATIONS: tuple[str, ...] = (
    "A dataset match names a documented service. It does not show that personal data was transmitted.",
    "An unmatched hostname stays unknown. Being third-party is not a tracker classification.",
    "A script or cookie match is not a maliciousness finding.",
    "Storage keys are not matched by name and do not become tracker findings.",
    "Subdomains match only when that dataset entry sets match_subdomains.",
    "No public-suffix library is installed. The matcher does not guess a registrable domain.",
    "The seed list is an original cited set. It is not EasyList, EasyPrivacy, or Disconnect.",
    "EvidenceCreate rows are built only when the caller supplies target_id. This engine does not insert database rows.",
)


class TrackerAssessment(BaseModel):
    """One hostname assessment tied to one collector observation."""

    model_config = ConfigDict(extra="forbid")

    assessment_id: str
    observed_hostname: str | None
    normalized_hostname: str | None
    observation_type: ObservationType
    party_type: PartyType
    matched_provider: str | None = None
    matched_category: str | None = None
    classification_status: ClassificationStatus
    detection_method: str
    confidence: float = Field(ge=0.0, le=1.0)
    confidence_basis: str
    dataset_version: str
    source_reference: str | None
    observation_reference: str
    assessed_at: datetime
    personal_data_transmission: Literal["not_determined"] = "not_determined"
    malicious_assessment: Literal["not_assessed"] = "not_assessed"
    match_kind: Literal["exact_domain", "explicit_subdomain", "none"] = "none"


class TrackerIntelligenceResult(BaseModel):
    """Assessments for one collection. Original observations are not modified."""

    model_config = ConfigDict(extra="forbid")

    dataset_version: str
    dataset_updated_at: datetime
    assessments: list[TrackerAssessment]
    limitations: list[str]
    counts: dict[str, int]
